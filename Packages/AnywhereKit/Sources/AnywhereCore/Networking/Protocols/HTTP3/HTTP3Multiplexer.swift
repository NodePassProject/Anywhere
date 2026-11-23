//
//  HTTP3Multiplexer.swift
//  Anywhere
//
//  Created by NodePassProject on 4/11/26.
//

import Foundation
import Synchronization

package nonisolated final class HTTP3Multiplexer: Multiplexer, Sendable {

    // MARK: - State

    package enum Phase: PhaseTransitionable {
        case idle, connecting, ready, draining, closed

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .connecting),
                 (.connecting, .ready),
                 (.ready, .draining):
                return true
            case (_, .closed):
                return old != .closed
            default:
                return false
            }
        }
    }

    package struct StreamEvents: Sendable {
        package let data: @Sendable (Data, Bool) -> Void
        package let error: @Sendable (Error) -> Void

        package init(data: @escaping @Sendable (Data, Bool) -> Void, error: @escaping @Sendable (Error) -> Void) {
            self.data = data
            self.error = error
        }
    }

    package struct StreamOpenWait: Sendable {
        package let owner: ObjectIdentifier
        package let isAbandoned: @Sendable () -> Bool

        package init(owner: ObjectIdentifier, isAbandoned: @escaping @Sendable () -> Bool) {
            self.owner = owner
            self.isAbandoned = isAbandoned
        }
    }

    private struct StreamOpenWaiter {
        let id: UInt64
        let owner: ObjectIdentifier
        let events: StreamEvents
        let continuation: CheckedContinuation<Int64?, Never>
        let deadline: DeadlineToken
    }

    // MARK: - Properties

    private let quic: QUICConnection

    private struct State: PhaseHolding {
        var phase: Phase = .idle

        var streams: [Int64: StreamEvents] = [:]

        var reservedStreams = 0
        var startedStreams = 0
        var isStreamBlocked = false
        var pendingGoaway = false

        var peerBidiStreamWindow: UInt64?
        var streamOpenWaiters: [StreamOpenWaiter] = []
        var nextStreamOpenWaiterID: UInt64 = 0

        var isDrainedIdle: Bool {
            phase == .draining && streams.isEmpty && startedStreams == 0 && reservedStreams == 0
        }

        var onClose: (@Sendable () -> Void)?

        var serverControlStreamID: Int64?
        var serverControlBuffer = Data()
        var pendingServerStreams: [Int64: Data] = [:]
        var ignoredServerStreams: Set<Int64> = []
        var serverSettingsReceived = false

        var peerMaxFieldSectionSize: UInt64 = UInt64.max
        var peerSupportsExtendedConnect = false
        var peerSupportsH3Datagram = false
    }
    private let state = Mutex(State())

    private let readySignal: AsyncThrowingStream<Never, Error>.Continuation
    private let readyTask: Task<Void, Error>

    package var peerMaxFieldSectionSize: UInt64 { state.withLock { $0.peerMaxFieldSectionSize } }
    package var peerSupportsExtendedConnect: Bool { state.withLock { $0.peerSupportsExtendedConnect } }
    package var peerSupportsH3Datagram: Bool { state.withLock { $0.peerSupportsH3Datagram } }

    package var peerBidiStreamWindow: UInt64? { state.withLock { $0.peerBidiStreamWindow } }

    private let maxConcurrentStreams = 512

    private static let streamCreditTimeout: Duration = .seconds(10)

    private static let maxServerControlBufferBytes = 64 * 1024

    package var isClosed: Bool {
        state.withLock { $0.phase == .closed }
    }

    package var poolIsStreamBlocked: Bool {
        state.withLock { $0.isStreamBlocked }
    }

    package var hasActiveStreams: Bool {
        state.withLock { $0.startedStreams > 0 || $0.reservedStreams > 0 }
    }

    // MARK: - Init

    package init(
        host: String,
        port: UInt16,
        serverName: String,
        tuning: QUICTuning = .http3,
        transport: QUICDatagramTransport? = nil
    ) {
        self.quic = QUICConnection(
            host: host,
            port: port,
            serverName: serverName,
            alpn: ["h3"],
            tuning: tuning,
            transport: transport
        )
        let (readyStream, readySignal) = AsyncThrowingStream.makeStream(of: Never.self)
        self.readySignal = readySignal
        self.readyTask = Task { for try await _ in readyStream {} }
    }

    // MARK: - Pool Interface

    package func setOnClose(_ hook: @escaping @Sendable () -> Void) {
        let fireNow: Bool = state.withLock { session in
            guard session.phase != .closed else { return true }
            session.onClose = hook
            return false
        }
        if fireNow { Task { hook() } }
    }

    package var isRetired: Bool {
        state.withLock { $0.phase == .draining || $0.phase == .closed }
    }

    package func tryReserveStream() -> Bool {
        state.withLock { session in
            guard session.phase != .closed && !session.isStreamBlocked else { return false }
            let count = session.startedStreams + session.reservedStreams
            guard count < maxConcurrentStreams else { return false }
            session.reservedStreams += 1
            return true
        }
    }

    package func forceReserveStream() -> Bool {
        state.withLock { session in
            guard session.phase != .closed && !session.isStreamBlocked else { return false }
            session.reservedStreams += 1
            return true
        }
    }

    package var activeStreamCount: Int {
        state.withLock { $0.startedStreams + $0.reservedStreams }
    }

    package func noteStreamStarted() -> Bool {
        state.withLock { session in
            session.reservedStreams = max(0, session.reservedStreams - 1)
            guard session.phase != .closed else { return false }
            session.startedStreams += 1
            return true
        }
    }

    // MARK: - Stream Creation

    package func openStream(events: StreamEvents, waitingForCredit wait: StreamOpenWait? = nil) async -> Int64? {
        guard let wait else {
            return self.state.withLock { session in
                guard session.phase == .ready else { return nil }
                guard session.streamOpenWaiters.isEmpty, let sid = self.quic.openBidiStream() else {
                    session.isStreamBlocked = true
                    return nil
                }
                session.streams[sid] = events
                return sid
            }
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Int64?, Never>) in
                let settled: Int64?? = self.state.withLock { session in
                    guard session.phase == .ready, !Task.isCancelled, !wait.isAbandoned() else { return .some(nil) }
                    if session.streamOpenWaiters.isEmpty, let sid = self.quic.openBidiStream() {
                        session.streams[sid] = events
                        return .some(sid)
                    }
                    let id = session.nextStreamOpenWaiterID
                    session.nextStreamOpenWaiterID &+= 1
                    let deadline = TickScheduler.shared.schedule(in: Self.streamCreditTimeout, precision: .relaxed) { [weak self] in
                        self?.removeStreamOpenWaiter { $0.id == id }
                    }
                    session.streamOpenWaiters.append(
                        StreamOpenWaiter(
                            id: id,
                            owner: wait.owner,
                            events: events,
                            continuation: continuation,
                            deadline: deadline
                        )
                    )
                    return nil
                }
                if let settled { continuation.resume(returning: settled) }
            }
        } onCancel: {
            self.cancelStreamOpen(owner: wait.owner)
        }
    }

    package func cancelStreamOpen(owner: ObjectIdentifier) {
        removeStreamOpenWaiter { $0.owner == owner }
    }

    private func removeStreamOpenWaiter(where matches: (StreamOpenWaiter) -> Bool) {
        let waiter: StreamOpenWaiter? = state.withLock { session in
            guard let index = session.streamOpenWaiters.firstIndex(where: matches) else { return nil }
            return session.streamOpenWaiters.remove(at: index)
        }
        guard let waiter else { return }
        waiter.deadline.cancel()
        waiter.continuation.resume(returning: nil)
    }

    private func handleBidiCredit() {
        let opened: [(waiter: StreamOpenWaiter, sid: Int64)] = state.withLock { session in
            guard session.phase == .ready else { return [] }
            var opened: [(waiter: StreamOpenWaiter, sid: Int64)] = []
            while !session.streamOpenWaiters.isEmpty, let sid = self.quic.openBidiStream() {
                let waiter = session.streamOpenWaiters.removeFirst()
                session.streams[sid] = waiter.events
                opened.append((waiter, sid))
            }
            return opened
        }
        for (waiter, sid) in opened {
            waiter.deadline.cancel()
            waiter.continuation.resume(returning: sid)
        }
    }

    private func failStreamOpenWaiters() {
        let waiters: [StreamOpenWaiter] = state.withLock { session in
            let waiters = session.streamOpenWaiters
            session.streamOpenWaiters.removeAll()
            return waiters
        }
        for waiter in waiters {
            waiter.deadline.cancel()
            waiter.continuation.resume(returning: nil)
        }
    }

    package func releaseUnopenedStream() {
        let shouldClose: Bool = state.withLock { session in
            guard session.phase != .closed else { return false }
            session.startedStreams = max(0, session.startedStreams - 1)
            return session.isDrainedIdle
        }
        if shouldClose {
            close()
        }
    }

    package func removeStream(_ streamID: Int64) {
        let shouldClose: Bool = state.withLock { session in
            let removed = session.streams.removeValue(forKey: streamID) != nil
            if removed {
                session.startedStreams = max(0, session.startedStreams - 1)
            }
            return session.isDrainedIdle
        }
        if shouldClose {
            close()
        }
    }

    package func markStreamBlocked() {
        state.withLock { $0.isStreamBlocked = true }
    }

    // MARK: - Connection Lifecycle

    package func ensureReady() async throws {
        enum Action { case ready; case park; case beginAndPark; case drainingFail; case closedFail }
        let action: Action = state.withLock { session in
            switch session.phase {
            case .ready:
                return .ready
            case .draining:
                return .drainingFail
            case .closed:
                return .closedFail
            case .connecting:
                return .park
            case .idle:
                session.transition(to: .connecting)
                return .beginAndPark
            }
        }
        switch action {
        case .ready:
            return
        case .drainingFail:
            throw AnywhereError.proxy(.http3, .connectionClosed(detail: "Session draining (GOAWAY)"))
        case .closedFail:
            try await readyTask.value
            throw AnywhereError.proxy(.http3, .connectionClosed(detail: "Session closed"))
        case .beginAndPark:
            startConnection()
            try await readyTask.value
        case .park:
            try await readyTask.value
        }
    }

    private func startConnection() {
        quic.handlers.withLock { handlers in
            handlers.connectionClosed = { [weak self] error in
                self?.failSession(error)
            }
            handlers.streamData = { [weak self] streamID, data, fin in
                self?.handleStreamData(streamID: streamID, data: data, fin: fin)
            }
            handlers.streamTermination = { [weak self] streamID, error, cause in
                self?.handleStreamTermination(streamID: streamID, error: error, cause: cause)
            }
            handlers.bidiCredit = { [weak self] _ in
                self?.handleBidiCredit()
            }
        }

        Task { [self] in
            do {
                try await quic.connect()
            } catch {
                failSession(error)
                return
            }
            let bidiStreamWindow = quic.availableBidiStreams
            self.openControlStreams()

            let outcome: (ready: Bool, goaway: (activeStreams: Int, shouldClose: Bool)?) = state.withLock { session in
                guard session.transition(to: .ready) else { return (false, nil) }
                session.peerBidiStreamWindow = bidiStreamWindow
                guard session.pendingGoaway else { return (true, nil) }
                session.pendingGoaway = false
                guard session.transition(to: .draining) else { return (true, nil) }
                session.isStreamBlocked = true
                return (true, (session.streams.count, session.isDrainedIdle))
            }
            if outcome.ready {
                readySignal.finish()
            }
            if let goaway = outcome.goaway, goaway.shouldClose {
                close()
            }
        }
    }

    private func openControlStreams() {
        if let sid = quic.openUniStream() {
            var payload = Data()
            payload.append(0x00)
            payload.append(HTTP3Framer.clientSettingsFrame())
            quic.submitStreamWrite(sid, data: payload)
        }
        if let sid = quic.openUniStream() {
            quic.submitStreamWrite(sid, data: Data([0x02]))
        }
        if let sid = quic.openUniStream() {
            quic.submitStreamWrite(sid, data: Data([0x03]))
        }
    }

    // MARK: - Stream Operations

    package func writeStream(_ streamID: Int64, data: Data, fin: Bool = false) async throws {
        try await quic.writeStream(streamID, data: data, fin: fin)
    }

    package func extendStreamOffset(_ streamID: Int64, count: Int) {
        quic.extendStreamOffset(streamID, count: count)
    }

    package func shutdownStream(_ streamID: Int64, code: HTTP3ErrorCode = .noError) {
        quic.shutdownStream(streamID, appErrorCode: code.rawValue)
    }

    // MARK: - Stream Data Demultiplex

    private enum DemultiplexEffect {
        case fail(Error)
        case goaway(activeStreams: Int, shouldClose: Bool)
        case abortStream(Int64, HTTP3ErrorCode)
    }

    private func handleStreamData(streamID: Int64, data: Data, fin: Bool) {
        if let sink = state.withLock({ $0.streams[streamID] }) {
            sink.data(data, fin)
            return
        }

        guard !data.isEmpty else { return }
        quic.extendStreamOffset(streamID, count: data.count)

        let isServerUni = (streamID & 0x03) == 0x03
        guard isServerUni else { return }

        let effects: [DemultiplexEffect] = state.withLock { session in
            if streamID == session.serverControlStreamID {
                session.serverControlBuffer.append(data)
                return Self.processServerControlFrames(&session)
            }
            if session.ignoredServerStreams.contains(streamID) { return [] }

            var buffer = session.pendingServerStreams.removeValue(forKey: streamID) ?? Data()
            buffer.append(data)
            guard !buffer.isEmpty else { return [] }
            let streamType = buffer[buffer.startIndex]
            switch streamType {
            case 0x00:
                guard session.serverControlStreamID == nil else {
                    return [.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "Duplicate server control stream")))]
                }
                session.serverControlStreamID = streamID
                session.serverControlBuffer = Data(buffer.dropFirst())
                return Self.processServerControlFrames(&session)
            case 0x01:
                return [.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "Server opened push stream without MAX_PUSH_ID")))]
            case 0x02, 0x03:
                session.ignoredServerStreams.insert(streamID)
                return []
            default:
                session.ignoredServerStreams.insert(streamID)
                if !Self.isReservedStreamType(streamType) {
                    return [.abortStream(streamID, .streamCreationError)]
                }
                return []
            }
        }

        perform(effects)
    }

    private func handleStreamTermination(
        streamID: Int64,
        error: Error?,
        cause: QUICConnection.StreamTerminationCause
    ) {
        guard let sink = state.withLock({ $0.streams[streamID] }) else { return }
        switch cause {
        case .reset:
            sink.error(error ?? AnywhereError.quic(.streamReset(applicationCode: HTTP3ErrorCode.noError.rawValue)))
        case .closed:
            if let error { sink.error(error) }
        }
    }

    private func perform(_ effects: [DemultiplexEffect]) {
        for effect in effects {
            switch effect {
            case .fail(let error):
                failSession(error)
            case .goaway(_, let shouldClose):
                failStreamOpenWaiters()
                if shouldClose {
                    close()
                }
            case .abortStream(let streamID, let code):
                quic.shutdownStream(streamID, appErrorCode: code.rawValue)
            }
        }
    }

    private static func isReservedStreamType(_ streamType: UInt8) -> Bool {
        streamType >= 0x21 && (UInt64(streamType) - 0x21) % 0x1f == 0
    }

    private static func processServerControlFrames(_ session: inout State) -> [DemultiplexEffect] {
        var effects: [DemultiplexEffect] = []
        while !session.serverControlBuffer.isEmpty {
            guard let (frame, consumed) = HTTP3Framer.parseFrame(from: session.serverControlBuffer) else {
                break
            }
            session.serverControlBuffer = Data(session.serverControlBuffer.dropFirst(consumed))

            if !session.serverSettingsReceived {
                guard frame.type == HTTP3FrameType.settings.rawValue else {
                    effects.append(.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "First control-stream frame was not SETTINGS"))))
                    return effects
                }
                session.serverSettingsReceived = true
                if !parseServerSettings(frame.payload, into: &session) {
                    effects.append(.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "Malformed SETTINGS frame"))))
                    return effects
                }
                continue
            }

            switch frame.type {
            case HTTP3FrameType.goaway.rawValue:
                if session.transition(to: .draining) {
                    session.isStreamBlocked = true
                    effects.append(.goaway(activeStreams: session.streams.count, shouldClose: session.isDrainedIdle))
                } else if session.phase == .connecting {
                    session.pendingGoaway = true
                }
            case HTTP3FrameType.settings.rawValue:
                effects.append(.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "Duplicate SETTINGS frame"))))
                return effects
            case HTTP3FrameType.data.rawValue,
                HTTP3FrameType.headers.rawValue,
                HTTP3FrameType.pushPromise.rawValue:
                effects.append(.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "Forbidden frame type \(frame.type) on control stream"))))
                return effects
            default:
                break
            }
        }
        if session.serverControlBuffer.count > maxServerControlBufferBytes {
            effects.append(.fail(AnywhereError.proxy(.http3, .connectionClosed(detail: "Control-stream frame too large"))))
        }
        return effects
    }

    private static func parseServerSettings(_ payload: Data, into session: inout State) -> Bool {
        var offset = 0
        var seen = Set<UInt64>()
        while offset < payload.count {
            guard let (id, idLen) = QUICVarInt.decode(from: payload, offset: offset) else {
                return false
            }
            offset += idLen
            guard let (value, valLen) = QUICVarInt.decode(from: payload, offset: offset) else {
                return false
            }
            offset += valLen

            if !seen.insert(id).inserted { return false }

            switch id {
            case HTTP3SettingsID.maxFieldSectionSize.rawValue:
                session.peerMaxFieldSectionSize = value
            case HTTP3SettingsID.enableConnectProtocol.rawValue:
                guard value == 0 || value == 1 else { return false }
                session.peerSupportsExtendedConnect = (value == 1)
            case HTTP3SettingsID.h3Datagram.rawValue:
                guard value == 0 || value == 1 else { return false }
                session.peerSupportsH3Datagram = (value == 1)
            case HTTP3SettingsID.qpackMaxTableCapacity.rawValue,
                 HTTP3SettingsID.qpackBlockedStreams.rawValue:
                break
            default:
                break
            }
        }
        return true
    }

    package func isWithinPeerFieldSectionLimit(_ headers: [(name: String, value: String)]) -> Bool {
        let limit = peerMaxFieldSectionSize
        if limit == UInt64.max { return true }
        var total: UInt64 = 0
        for header in headers {
            total = total &+ UInt64(header.name.utf8.count) &+ UInt64(header.value.utf8.count) &+ 32
            if total > limit { return false }
        }
        return true
    }

    // MARK: - Close

    package func close(error: Error? = nil) {
        failSession(error ?? AnywhereError.proxy(.http3, .connectionClosed(detail: "Session closed")))
    }

    private func failSession(_ error: Error) {
        typealias Teardown = (victims: [StreamEvents], onClose: (@Sendable () -> Void)?)
        let teardown: Teardown? = state.withLock { session in
            guard session.transition(to: .closed) else { return nil }
            let victims = Array(session.streams.values)
            session.streams.removeAll()
            session.startedStreams = 0
            session.reservedStreams = 0
            let hook = session.onClose
            session.onClose = nil
            return (victims, hook)
        }
        guard let (victims, onClose) = teardown else { return }

        failStreamOpenWaiters()
        readySignal.finish(throwing: error)

        for sink in victims {
            sink.error(error)
        }

        quic.close()
        onClose?()
    }
}
