//
//  TCPTransport.swift
//  Anywhere
//
//  Created by NodePassProject on 7/14/26.
//

import Foundation
import Synchronization

package nonisolated final class TCPTransport: ByteTransport, Sendable {

    // MARK: Constants

    private static let connectTimeout: UInt32 = 16
    private static let maxReceiveLength = 128 * 1024

    // MARK: State

    package enum Phase: PhaseTransitionable {
        case idle
        case connecting
        case ready
        case cancelled

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .connecting),
                 (.connecting, .ready):
                return true
            case (_, .cancelled):
                return old != .cancelled
            default:
                return false
            }
        }
    }

    private struct State: PhaseHolding {
        var phase: Phase = .idle

        var engine: TCPTransportEngine?
        var flowSlot: FlowSlot?
        var failure: AnywhereError?
        var eofLatched = false
    }

    private let state = Mutex(State())

    private let host: String
    private let port: UInt16
    private let resolution: DialResolution
    package let endpointDescription: String

    private let dialAttempt: ConnectionMetrics.Attempt?

    package init(host: String, port: UInt16, resolution: DialResolution = .system) {
        self.host = host
        self.port = port
        self.resolution = resolution
        self.endpointDescription = "\(host):\(port)"
        self.dialAttempt = ConnectionMetrics.currentAttempt
    }

    deinit {
        cancel()
    }

    package var isReady: Bool {
        state.withLock { $0.phase == .ready }
    }

    // MARK: - Connect

    package func connect(initialData: Data? = nil) async throws {
        guard port != 0 else {
            throw AnywhereError.transport(.connectionFailed(endpoint: nil, detail: "invalid port \(port)"))
        }
        let candidates = try await SocketAddress.dialCandidates(host: host, port: port, resolution: resolution)
        let slot = FlowSlot(scope: .tcp, subject: endpointDescription)

        let engine = TCPTransportEngine(candidates: candidates, connectTimeout: Self.connectTimeout)

        let live: Bool = state.withLock { state in
            guard state.transition(to: .connecting) else { return false }
            state.flowSlot = slot
            state.engine = engine
            return true
        }
        guard live else {
            slot.release()
            throw AnywhereError.transport(.terminated)
        }

        if let initialData, !initialData.isEmpty {
            do {
                try await engine.send(initialData)
            } catch {
                let cause = latchedFailure() ?? AnywhereError.networkFailure(error, operation: .connect)
                cancel()
                throw cause
            }
        }
        let published: Bool = state.withLock { $0.transition(to: .ready) }
        guard published else { throw AnywhereError.transport(.terminated) }
    }

    // MARK: - ByteTransport

    package func send(_ data: Data) async throws {
        let engine = try activeEngine()
        do {
            try await engine.send(data)
        } catch {
            throw latchedFailure() ?? AnywhereError.networkFailure(error, operation: .send)
        }
    }

    package func receive() async throws -> TransportChunk {
        while true {
            if state.withLock({ $0.eofLatched }) { return .end }
            let engine = try activeEngine()

            let message: (content: Data, endOfStream: Bool)
            do {
                message = try await engine.receive(atMost: Self.maxReceiveLength)
            } catch {
                throw latchedFailure() ?? AnywhereError.networkFailure(error, operation: .receive)
            }

            if !message.content.isEmpty {
                dialAttempt?.noteServerResponse()
                if message.endOfStream { state.withLock { $0.eofLatched = true } }
                return .bytes(message.content)
            }
            if message.endOfStream {
                state.withLock { $0.eofLatched = true }
                return .end
            }
        }
    }

    package func cancel() {
        let (engine, slot): (TCPTransportEngine?, FlowSlot?) = state.withLock { state in
            if state.failure == nil { state.failure = .transport(.terminated) }
            state.transition(to: .cancelled)
            let pair = (state.engine, state.flowSlot)
            state.engine = nil
            state.flowSlot = nil
            return pair
        }
        engine?.cancel()
        slot?.release()
    }

    // MARK: - Helpers

    private func activeEngine() throws -> TCPTransportEngine {
        try state.withLock { state in
            if let failure = state.failure { throw failure }
            if state.phase == .cancelled { throw AnywhereError.transport(.terminated) }
            guard let engine = state.engine else { throw AnywhereError.transport(.notConnected) }
            return engine
        }
    }

    private func latchedFailure() -> AnywhereError? {
        state.withLock { $0.failure }
    }
}

// MARK: - Engine

package nonisolated final class TCPTransportEngine: Sendable {
    private typealias Received = (content: Data, endOfStream: Bool)

    private struct PendingWrite {
        let data: Data
        var offset: Int
        let continuation: CheckedContinuation<Void, any Error>
    }

    private struct PendingRead {
        let maxLength: Int
        let continuation: CheckedContinuation<Received, any Error>
    }

    private enum Phase {
        case connecting
        case connected(SocketReadinessBridge)
        case failed(Int32)
        case closed
    }

    private enum WriteOutcome {
        case done
        case wouldBlock
        case failed(Int32)
    }

    private enum ReadOutcome {
        case content(Data, endOfStream: Bool)
        case wouldBlock
        case failed(Int32)
    }

    private struct State {
        var phase = Phase.connecting
        var attempts: [SocketReadinessBridge] = []
        var candidates: ArraySlice<SocketAddress>
        var staggerTimer: BridgeDeadlineTimer?
        var lastFailure = EHOSTUNREACH
        var pendingWrites: [PendingWrite] = []
        var pendingRead: PendingRead?
    }

    private struct Resumptions {
        var writes: [CheckedContinuation<Void, any Error>] = []
        var failedWrites: [CheckedContinuation<Void, any Error>] = []
        var failedRead: CheckedContinuation<Received, any Error>?
        var read: (continuation: CheckedContinuation<Received, any Error>, value: Received)?
        var failure: (any Error)?

        func resume() {
            for continuation in writes { continuation.resume() }
            if let read { read.continuation.resume(returning: read.value) }
            guard let failure else { return }
            for continuation in failedWrites { continuation.resume(throwing: failure) }
            failedRead?.resume(throwing: failure)
        }
    }

    private static let attemptStaggerNanoseconds: UInt64 = 250_000_000

    private let state: Mutex<State>
    private let queue = DispatchQueue(label: "com.argsment.Anywhere.TCPTransport", qos: .userInitiated)
    private let connectTimeout: UInt32

    package init(candidates: [SocketAddress], connectTimeout: UInt32) {
        self.connectTimeout = connectTimeout
        state = Mutex(State(candidates: candidates[...]))
        state.withLock { state in
            if !startAttempt(&state) {
                state.phase = .failed(state.lastFailure)
            }
        }
    }

    deinit {
        cancel()
    }

    // MARK: Surface

    package func cancel() {
        let resumptions: Resumptions? = state.withLock { state in
            if case .closed = state.phase { return nil }
            if case .connected(let socket) = state.phase { socket.close() }
            state.phase = .closed
            abandonAttempts(&state)
            return drainWaiters(&state, failure: CancellationError())
        }
        resumptions?.resume()
    }

    package func send(_ data: Data) async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                if let immediate = submit(data, continuation) {
                    continuation.resume(with: immediate)
                }
            }
        } onCancel: {
            cancel()
        }
    }

    package func receive(atMost maxLength: Int) async throws -> (content: Data, endOfStream: Bool) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Received, any Error>) in
                if let immediate = submit(maxLength, continuation) {
                    continuation.resume(with: immediate)
                }
            }
        } onCancel: {
            cancel()
        }
    }

    // MARK: Submission

    private func submit(
        _ data: Data,
        _ continuation: CheckedContinuation<Void, any Error>
    ) -> Result<Void, any Error>? {
        let (result, resumptions): (Result<Void, any Error>?, Resumptions?) = state.withLock { state in
            switch state.phase {
            case .closed:
                return (.failure(CancellationError()), nil)
            case .failed(let code):
                return (.failure(AnywhereError.socketFailure(code, operation: .send)), nil)
            case .connecting:
                guard !data.isEmpty else { return (.success(()), nil) }
                state.pendingWrites.append(PendingWrite(data: data, offset: 0, continuation: continuation))
                return (nil, nil)
            case .connected(let socket):
                guard !data.isEmpty else { return (.success(()), nil) }
                var offset = 0
                if state.pendingWrites.isEmpty {
                    switch Self.write(data, from: &offset, to: socket.descriptor) {
                    case .done:
                        return (.success(()), nil)
                    case .wouldBlock:
                        break
                    case .failed(let code):
                        let failure = AnywhereError.socketFailure(code, operation: .send)
                        return (.failure(failure), fail(&state, code: code, operation: .send))
                    }
                }
                state.pendingWrites.append(PendingWrite(data: data, offset: offset, continuation: continuation))
                socket.setWriteInterest(true)
                return (nil, nil)
            }
        }
        resumptions?.resume()
        return result
    }

    private func submit(
        _ maxLength: Int,
        _ continuation: CheckedContinuation<Received, any Error>
    ) -> Result<Received, any Error>? {
        let (result, resumptions): (Result<Received, any Error>?, Resumptions?) = state.withLock { state in
            switch state.phase {
            case .closed:
                return (.failure(CancellationError()), nil)
            case .failed(let code):
                return (.failure(AnywhereError.socketFailure(code, operation: .receive)), nil)
            case .connecting:
                state.pendingRead = PendingRead(maxLength: maxLength, continuation: continuation)
                return (nil, nil)
            case .connected(let socket):
                if state.pendingRead == nil {
                    switch Self.read(atMost: maxLength, from: socket.descriptor, onlyIfAvailable: true) {
                    case .content(let data, let endOfStream):
                        return (.success((data, endOfStream)), nil)
                    case .wouldBlock:
                        break
                    case .failed(let code):
                        let failure = AnywhereError.socketFailure(code, operation: .receive)
                        return (.failure(failure), fail(&state, code: code, operation: .receive))
                    }
                }
                state.pendingRead = PendingRead(maxLength: maxLength, continuation: continuation)
                socket.setReadInterest(true)
                return (nil, nil)
            }
        }
        resumptions?.resume()
        return result
    }

    // MARK: Connection attempts

    private func startAttempt(_ state: inout State) -> Bool {
        while let candidate = state.candidates.popFirst() {
            let descriptor = candidate.makeSocket(type: SOCK_STREAM)
            guard descriptor >= 0 else {
                state.lastFailure = errno
                continue
            }
            SocketAddress.setOption(descriptor, IPPROTO_TCP, TCP_NODELAY, 1)
            SocketAddress.setOption(descriptor, SOL_SOCKET, SO_KEEPALIVE, 1)
            SocketAddress.setOption(descriptor, IPPROTO_TCP, TCP_KEEPALIVE, 30)
            SocketAddress.setOption(descriptor, IPPROTO_TCP, TCP_KEEPCNT, 3)
            SocketAddress.setOption(descriptor, IPPROTO_TCP, TCP_KEEPINTVL, 10)
            SocketAddress.setOption(descriptor, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, Int32(connectTimeout))

            let code = candidate.connect(descriptor)
            guard code == 0 || code == EINPROGRESS else {
                close(descriptor)
                state.lastFailure = code
                continue
            }
            let socket = SocketReadinessBridge(
                descriptor: descriptor,
                queue: queue,
                onReadable: { [weak self] in self?.handleReadable() },
                onWritable: { [weak self] in self?.handleWritable(descriptor) }
            )
            if code == 0 {
                establish(socket, &state)
                return true
            }
            state.attempts.append(socket)
            socket.setWriteInterest(true)
            scheduleStagger(&state)
            return true
        }
        return false
    }

    private func scheduleStagger(_ state: inout State) {
        guard !state.candidates.isEmpty else {
            state.staggerTimer?.parkUntilRearmed()
            return
        }
        if state.staggerTimer == nil {
            state.staggerTimer = BridgeDeadlineTimer(queue: queue) { [weak self] in
                self?.handleStagger()
            }
        }
        state.staggerTimer?.schedule(afterNanoseconds: Self.attemptStaggerNanoseconds)
    }

    private func abandonAttempts(_ state: inout State) {
        for attempt in state.attempts { attempt.close() }
        state.attempts = []
        state.candidates = []
        state.staggerTimer?.cancel()
        state.staggerTimer = nil
    }

    private func establish(_ socket: SocketReadinessBridge, _ state: inout State) {
        abandonAttempts(&state)
        state.phase = .connected(socket)
    }

    private func settleAttempt(_ descriptor: Int32, _ state: inout State) -> Resumptions? {
        guard let index = state.attempts.firstIndex(where: { $0.descriptor == descriptor }) else { return nil }
        let socket = state.attempts.remove(at: index)
        let code = SocketAddress.option(descriptor, SOL_SOCKET, SO_ERROR)
        guard code == 0 else {
            socket.close()
            state.lastFailure = code
            if state.attempts.isEmpty, !startAttempt(&state) {
                return fail(&state, code: state.lastFailure, operation: .connect)
            }
            if case .connected = state.phase {
                return flush(&state)
            }
            return nil
        }
        establish(socket, &state)
        return flush(&state)
    }

    // MARK: Events

    private func handleStagger() {
        let resumptions: Resumptions? = state.withLock { state in
            guard case .connecting = state.phase, !state.candidates.isEmpty else { return nil }
            if !startAttempt(&state), state.attempts.isEmpty {
                return fail(&state, code: state.lastFailure, operation: .connect)
            }
            if case .connected = state.phase {
                return flush(&state)
            }
            return nil
        }
        resumptions?.resume()
    }

    private func handleWritable(_ descriptor: Int32) {
        let resumptions: Resumptions? = state.withLock { state in
            switch state.phase {
            case .connecting:
                return settleAttempt(descriptor, &state)
            case .connected(let socket) where socket.descriptor == descriptor:
                return flush(&state)
            case .connected, .failed, .closed:
                return nil
            }
        }
        resumptions?.resume()
    }

    private func handleReadable() {
        let resumptions: Resumptions? = state.withLock { state in
            guard case .connected(let socket) = state.phase else { return nil }
            guard let pending = state.pendingRead else {
                socket.setReadInterest(false)
                return nil
            }
            switch Self.read(atMost: pending.maxLength, from: socket.descriptor, onlyIfAvailable: false) {
            case .content(let data, let endOfStream):
                state.pendingRead = nil
                socket.setReadInterest(false)
                var resumptions = Resumptions()
                resumptions.read = (pending.continuation, (data, endOfStream))
                return resumptions
            case .wouldBlock:
                return nil
            case .failed(let code):
                return fail(&state, code: code, operation: .receive)
            }
        }
        resumptions?.resume()
    }

    private func flush(_ state: inout State) -> Resumptions? {
        guard case .connected(let socket) = state.phase else { return nil }
        var resumptions = Resumptions()
        while !state.pendingWrites.isEmpty {
            var offset = state.pendingWrites[0].offset
            switch Self.write(state.pendingWrites[0].data, from: &offset, to: socket.descriptor) {
            case .done:
                resumptions.writes.append(state.pendingWrites.removeFirst().continuation)
                continue
            case .wouldBlock:
                state.pendingWrites[0].offset = offset
            case .failed(let code):
                var failed = fail(&state, code: code, operation: .send)
                failed.writes = resumptions.writes
                return failed
            }
            break
        }
        socket.setWriteInterest(!state.pendingWrites.isEmpty)
        if state.pendingRead != nil { socket.setReadInterest(true) }
        return resumptions
    }

    private func fail(
        _ state: inout State,
        code: Int32,
        operation: AnywhereError.Transport.Operation
    ) -> Resumptions {
        if case .connected(let socket) = state.phase { socket.close() }
        state.phase = .failed(code)
        abandonAttempts(&state)
        return drainWaiters(&state, failure: AnywhereError.socketFailure(code, operation: operation))
    }

    private func drainWaiters(_ state: inout State, failure: any Error) -> Resumptions {
        var resumptions = Resumptions()
        resumptions.failedWrites = state.pendingWrites.map(\.continuation)
        resumptions.failedRead = state.pendingRead?.continuation
        resumptions.failure = failure
        state.pendingWrites = []
        state.pendingRead = nil
        return resumptions
    }

    // MARK: Syscalls

    private static func write(_ data: Data, from offset: inout Int, to descriptor: Int32) -> WriteOutcome {
        data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return .done }
            while offset < buffer.count {
                let written = Darwin.write(descriptor, base + offset, buffer.count - offset)
                if written > 0 {
                    offset += written
                    continue
                }
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN { return .wouldBlock }
                return .failed(code)
            }
            return .done
        }
    }

    private static func read(atMost maxLength: Int, from descriptor: Int32, onlyIfAvailable: Bool) -> ReadOutcome {
        let available = Int(SocketAddress.option(descriptor, SOL_SOCKET, SO_NREAD))
        if available == 0, onlyIfAvailable { return .wouldBlock }
        let capacity = max(1, min(available, maxLength))
        guard let buffer = malloc(capacity) else { return .failed(ENOMEM) }
        while true {
            let count = Darwin.read(descriptor, buffer, capacity)
            if count > 0 {
                return .content(Data(bytesNoCopy: buffer, count: count, deallocator: .free), endOfStream: false)
            }
            if count < 0, errno == EINTR { continue }
            let code = errno
            free(buffer)
            if count == 0 { return .content(Data(), endOfStream: true) }
            if code == EAGAIN { return .wouldBlock }
            return .failed(code)
        }
    }
}
