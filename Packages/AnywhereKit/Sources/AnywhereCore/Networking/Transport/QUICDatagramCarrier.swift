//
//  QUICDatagramCarrier.swift
//  Anywhere
//
//  Created by NodePassProject on 5/21/26.
//

import Foundation
import Synchronization
import Darwin

package nonisolated struct QUICDatagramEngineSink: Sendable {
    fileprivate weak var carrier: QUICDatagramCarrier?

    package func ready() {
        carrier?.update { $0.handleReady() }
    }

    package func waiting(_ code: Int32) {
        carrier?.update { $0.handleWaiting(code) }
    }

    package func failed(_ code: Int32) {
        carrier?.update { $0.deliverError(code) }
    }

    package func packet(_ datagram: Data) {
        carrier?.deliverPacket(datagram)
    }

    package func finished() {
        carrier?.update { $0.handleEngineFinished() }
    }
}

package nonisolated final class QUICDatagramCarrier: Sendable {
    private let state: QUICState<QUICDatagramCarrierCore>

    package init(obfuscator: QUICPacketObfuscator?, executor: BridgeExecutor) {
        state = QUICState(QUICDatagramCarrierCore(obfuscator: obfuscator, executor: executor), queue: executor.queue)
        state.update { $0.owner = self }
    }

    fileprivate func update<T: Sendable>(_ body: (QUICDatagramCarrierCore) -> T) -> T { state.update(body) }
    package var onPathDown: (@Sendable () -> Void)? {
        get { state.read { $0.onPathDown } }
        set { update { $0.onPathDown = newValue } }
    }
    package func connect(remoteAddr: sockaddr_storage, localAddr: inout sockaddr_storage) throws {
        let result: Result<sockaddr_storage, Error> = update { core in
            Result {
                var local = sockaddr_storage()
                try core.connect(remoteAddr: remoteAddr, localAddr: &local)
                return local
            }
        }
        localAddr = try result.get()
    }
    package func startReceiving(onPacket: @escaping @Sendable (Data) -> Void, onError: @escaping @Sendable (Int32) -> Void) {
        update { $0.startReceiving(onPacket: onPacket, onError: onError) }
    }
    package func send(_ datagrams: [Data]) {
        guard !datagrams.isEmpty else { return }
        state.read { $0.sendingEngine }?.send(datagrams)
    }
    package func setReceiveDelayBudget(_ nanoseconds: UInt64) {
        state.read { $0.sendingEngine }?.setReceiveDelayBudget(nanoseconds)
    }
    package func close() { update { $0.close() } }

    fileprivate func deliverPacket(_ packet: Data) {
        state.read { $0.receivingPacketHandler }?(packet)
    }
}

package nonisolated final class QUICDatagramCarrierCore: QUICPublishingState {
    package weak var owner: QUICDatagramCarrier?
    package var publications: [@Sendable () -> Void] = []
    package func publish(_ action: @escaping @Sendable () -> Void) { publications.append(action) }

    private let obfuscator: QUICPacketObfuscator?
    private let executor: BridgeExecutor

    private enum Phase: PhaseTransitionable {
        case idle
        case connecting(QUICDatagramEngine)
        case ready(QUICDatagramEngine)
        case failed(Int32)
        case finished
        case closed

        var engine: QUICDatagramEngine? {
            switch self {
            case .connecting(let engine), .ready(let engine): engine
            case .idle, .failed, .finished, .closed: nil
            }
        }

        var label: String {
            switch self {
            case .idle: "idle"
            case .connecting: "connecting"
            case .ready: "ready"
            case .failed(let code): "failed(\(code))"
            case .finished: "finished"
            case .closed: "closed"
            }
        }

        var isTerminal: Bool {
            switch self {
            case .failed, .finished, .closed: true
            case .idle, .connecting, .ready: false
            }
        }

        var isClosed: Bool {
            if case .closed = self { true } else { false }
        }

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .connecting),
                 (.connecting, .ready):
                return true
            case (_, .failed), (_, .finished):
                return !old.isTerminal
            case (_, .closed):
                return !old.isClosed
            default:
                return false
            }
        }
    }
    private var phase: Phase = .idle

    private var packetHandler: (@Sendable (Data) -> Void)?
    private var receiveErrorHandler: (@Sendable (Int32) -> Void)?

    package var onPathDown: (@Sendable () -> Void)?

    private var flowSlot: FlowSlot?

    package init(obfuscator: QUICPacketObfuscator?, executor: BridgeExecutor) {
        self.obfuscator = obfuscator
        self.executor = executor
    }

    deinit {
        phase.engine?.close()
    }

    package var sendingEngine: QUICDatagramEngine? { phase.engine }

    package var receivingPacketHandler: (@Sendable (Data) -> Void)? {
        switch phase {
        case .connecting, .ready: packetHandler
        case .idle, .failed, .finished, .closed: nil
        }
    }

    // MARK: - Connect

    package func connect(remoteAddr: sockaddr_storage, localAddr: inout sockaddr_storage) throws {
        guard case .idle = phase else {
            throw AnywhereError.quic(.connectionFailed(detail: "carrier is \(phase.label)"))
        }
        guard let remote = SocketAddress(remoteAddr) else {
            throw AnywhereError.quic(.connectionFailed(detail: "invalid remote address"))
        }
        Self.fillAnyLocalAddr(&localAddr, family: remoteAddr.ss_family)

        flowSlot = FlowSlot(scope: .quic, subject: "Datagram carrier")

        let sink = QUICDatagramEngineSink(carrier: owner)
        Phase.transition(
            &phase,
            to: .connecting(QUICDatagramEngine(remote: remote, obfuscator: obfuscator, executor: executor, sink: sink))
        )
    }

    // MARK: - Receive

    package func startReceiving(
        onPacket: @escaping @Sendable (Data) -> Void,
        onError: @escaping @Sendable (Int32) -> Void
    ) {
        let deadCode: Int32?
        switch phase {
        case .failed(let code):
            deadCode = code
        case .finished, .closed:
            deadCode = POSIXErrorCode.ECONNABORTED.rawValue
        case .idle, .connecting, .ready:
            deadCode = nil
        }
        if let deadCode {
            publish { onError(deadCode) }
            return
        }
        packetHandler = onPacket
        receiveErrorHandler = onError
    }

    // MARK: - Close

    package func close() {
        if case .closed = phase { return }
        releaseFlowSlot()
        phase.engine?.close()
        Phase.transition(&phase, to: .closed)
        packetHandler = nil
        receiveErrorHandler = nil
        onPathDown = nil
    }

    // MARK: - State handling

    fileprivate func handleReady() {
        guard case .connecting(let engine) = phase else { return }
        Phase.transition(&phase, to: .ready(engine))
    }

    fileprivate func handleWaiting(_ code: Int32) {
        switch phase {
        case .ready:
            if let onPathDown {
                publish { onPathDown() }
            } else {
                enterFailed(code)
            }
        case .connecting:
            enterFailed(code)
        case .idle, .failed, .finished, .closed:
            break
        }
    }

    fileprivate func handleEngineFinished() {
        releaseFlowSlot()
        switch phase {
        case .idle, .failed, .finished, .closed:
            return
        case .connecting, .ready:
            if case .ready(let engine) = phase, let onPathDown {
                engine.close()
                Phase.transition(&phase, to: .finished)
                publish { onPathDown() }
            } else {
                enterFailed(POSIXErrorCode.ECONNABORTED.rawValue)
            }
        }
    }

    // MARK: - Errors

    fileprivate func deliverError(_ code: Int32) {
        enterFailed(code)
    }

    private func enterFailed(_ code: Int32) {
        switch phase {
        case .failed, .finished, .closed:
            return
        case .idle, .connecting, .ready:
            break
        }
        phase.engine?.close()
        Phase.transition(&phase, to: .failed(code))
        releaseFlowSlot()
        if let handler = receiveErrorHandler {
            receiveErrorHandler = nil
            publish { handler(code) }
        }
    }

    private func releaseFlowSlot() {
        flowSlot?.release()
        flowSlot = nil
    }

    // MARK: - Address conversion

    private static func fillAnyLocalAddr(_ localAddr: inout sockaddr_storage, family: sa_family_t) {
        if Int32(family) == AF_INET {
            withUnsafeMutablePointer(to: &localAddr) { storage in
                storage.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    sin.pointee = sockaddr_in()
                    sin.pointee.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    sin.pointee.sin_family = sa_family_t(AF_INET)
                    sin.pointee.sin_addr.s_addr = INADDR_ANY
                }
            }
        } else {
            withUnsafeMutablePointer(to: &localAddr) { storage in
                storage.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    sin6.pointee = sockaddr_in6()
                    sin6.pointee.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                    sin6.pointee.sin6_family = sa_family_t(AF_INET6)
                    sin6.pointee.sin6_addr = in6addr_any
                }
            }
        }
    }
}

// MARK: - Engine

package nonisolated final class QUICDatagramEngine: Sendable {
    private static let droppedSendCodes: Set<Int32> = [EAGAIN, ENOBUFS, EMSGSIZE, ECONNREFUSED]

    private enum PreludePhase {
        case initial, sent, failed
    }

    private final class Receiver: Sendable {
        private static let capacity = 65536
        private static let batch = 64
        private static let bulkDatagram = 1024
        private static let burstGap: UInt64 = 250_000
        private static let initialPollInterval: UInt64 = 250_000
        private static let minimumPollInterval: UInt64 = 62_500
        private static let maximumPollInterval: UInt64 = 1_000_000
        private static let sparsePoll = 4
        private static let densePoll = 16
        private static let productiveEpisode = 2
        private static let minimumPenalty: UInt64 = 4_000_000
        private static let maximumPenalty: UInt64 = 1_000_000_000

        private struct State {
            let base = UnsafeMutableRawPointer.allocate(byteCount: Receiver.capacity, alignment: 16)
            weak var socket: SocketReadinessBridge?
            var timer: BridgeDeadlineTimer?
            var lastReadableAt: UInt64 = 0
            var pollInterval: UInt64 = 0
            var delayBudget: UInt64 = 0
            var productivePolls = 0
            var penalty: UInt64 = 0
            var suppressedUntil: UInt64 = 0

            var pollLimit: UInt64 { min(delayBudget, Receiver.maximumPollInterval) }

            mutating func endEpisode(at now: UInt64) {
                pollInterval = 0
                guard productivePolls < Receiver.productiveEpisode else {
                    penalty = 0
                    return
                }
                penalty = min(max(penalty * 2, Receiver.minimumPenalty), Receiver.maximumPenalty)
                suppressedUntil = now &+ penalty
            }
        }

        private let descriptor: Int32
        private let obfuscator: QUICPacketObfuscator?
        private let sink: QUICDatagramEngineSink
        private let terminated: OneShotLatch
        private let state = Mutex(State())

        init(
            descriptor: Int32,
            obfuscator: QUICPacketObfuscator?,
            sink: QUICDatagramEngineSink,
            terminated: OneShotLatch
        ) {
            self.descriptor = descriptor
            self.obfuscator = obfuscator
            self.sink = sink
            self.terminated = terminated
        }

        deinit {
            state.withLock { state in
                state.timer?.cancel()
                state.base.deallocate()
            }
        }

        func attach(socket: SocketReadinessBridge, timer: BridgeDeadlineTimer) {
            state.withLock { state in
                state.socket = socket
                state.timer = timer
            }
        }

        func setDelayBudget(_ nanoseconds: UInt64) {
            state.withLock { $0.delayBudget = nanoseconds }
        }

        func stop() {
            state.withLock { state in
                state.pollInterval = 0
                state.timer?.cancel()
                state.timer = nil
            }
        }

        func handleReadable() {
            let drained = drain()
            state.withLock { state in
                let now = MonotonicClock.nanoseconds
                let burst = drained.bulk >= 2 || (drained.bulk == 1 && now &- state.lastReadableAt < Self.burstGap)
                state.lastReadableAt = now
                let limit = state.pollLimit
                guard burst, state.pollInterval == 0, limit >= Self.minimumPollInterval, now >= state.suppressedUntil,
                      let timer = state.timer, !terminated.isClaimed else { return }
                state.pollInterval = min(Self.initialPollInterval, limit)
                state.productivePolls = 0
                state.socket?.setReadInterest(false)
                timer.schedule(afterNanoseconds: state.pollInterval)
            }
        }

        func handlePoll() {
            guard state.withLock({ $0.pollInterval != 0 }), !terminated.isClaimed else { return }
            let received = drain().received
            state.withLock { state in
                guard state.pollInterval != 0, let timer = state.timer, !terminated.isClaimed else { return }
                let now = MonotonicClock.nanoseconds
                state.lastReadableAt = now
                if received >= 2 { state.productivePolls += 1 }
                state.pollInterval = Self.nextPollInterval(
                    after: received,
                    current: state.pollInterval,
                    limit: state.pollLimit
                )
                guard state.pollInterval != 0 else {
                    state.endEpisode(at: now)
                    timer.parkUntilRearmed()
                    state.socket?.setReadInterest(true)
                    return
                }
                timer.schedule(afterNanoseconds: received >= Self.batch ? 0 : state.pollInterval)
            }
        }

        private static func nextPollInterval(after received: Int, current: UInt64, limit: UInt64) -> UInt64 {
            guard received > 0, limit >= minimumPollInterval else { return 0 }
            var interval = current
            if received >= densePoll {
                interval = max(interval / 2, minimumPollInterval)
            } else if received < sparsePoll {
                guard received >= 2 || interval < limit else { return 0 }
                interval *= 2
            }
            return min(interval, limit)
        }

        private func drain() -> (received: Int, bulk: Int) {
            let base = state.withLock { $0.base }
            var received = 0
            var bulk = 0
            while received < Self.batch, !terminated.isClaimed {
                let count = Darwin.recv(descriptor, base, Self.capacity, 0)
                if count < 0 {
                    let code = errno
                    if code == EINTR { continue }
                    if code == EAGAIN { break }
                    if terminated.claim() {
                        sink.failed(code)
                        sink.finished()
                    }
                    break
                }
                received += 1
                if count >= Self.bulkDatagram { bulk += 1 }
                guard count > 0 else { continue }
                let content = Data(bytes: base, count: count)
                if let obfuscator {
                    if let opened = obfuscator.open(content) {
                        sink.packet(opened)
                    }
                } else {
                    sink.packet(content)
                }
            }
            return (received, bulk)
        }
    }

    private let socket: SocketReadinessBridge?
    private let receiver: Receiver?
    private let obfuscator: QUICPacketObfuscator?
    private let executor: BridgeExecutor
    private let sink: QUICDatagramEngineSink
    private let preludePhase = Mutex(PreludePhase.initial)
    private let pathLost = OneShotLatch()

    private let terminated = OneShotLatch()

    package init(remote: SocketAddress, obfuscator: QUICPacketObfuscator?, executor: BridgeExecutor, sink: QUICDatagramEngineSink) {
        self.obfuscator = obfuscator
        self.executor = executor
        self.sink = sink

        let descriptor = remote.makeSocket(type: SOCK_DGRAM)
        var failure = descriptor >= 0 ? remote.connect(descriptor) : errno
        if descriptor < 0, failure == 0 { failure = EIO }
        guard failure == 0 else {
            if descriptor >= 0 { Darwin.close(descriptor) }
            socket = nil
            receiver = nil
            terminated.claim()
            let code = failure
            executor.queue.async { sink.failed(code) }
            return
        }

        let receiver = Receiver(descriptor: descriptor, obfuscator: obfuscator, sink: sink, terminated: terminated)
        let pathLost = pathLost
        let socket = SocketReadinessBridge(
            descriptor: descriptor,
            queue: executor.queue,
            onReadable: { receiver.handleReadable() },
            onWritable: {},
            onPathLost: {
                if pathLost.claim() { sink.waiting(EADDRNOTAVAIL) }
            }
        )
        receiver.attach(
            socket: socket,
            timer: BridgeDeadlineTimer(queue: executor.queue) { [weak receiver] in receiver?.handlePoll() }
        )
        self.socket = socket
        self.receiver = receiver
        socket.setReadInterest(true)
        executor.queue.async { sink.ready() }
    }

    deinit {
        terminated.claim()
        receiver?.stop()
        socket?.close()
    }

    package func send(_ datagrams: [Data]) {
        if executor.isOnQueue {
            transmit(datagrams)
        } else {
            executor.queue.async { [self] in transmit(datagrams) }
        }
    }

    private func transmit(_ datagrams: [Data]) {
        guard let socket, !terminated.isClaimed else { return }
        if let obfuscator = obfuscator as? QUICPreludeCapable {
            let code = preludePhase.withLock { phase -> Int32 in
                switch phase {
                case .sent:
                    return 0
                case .failed:
                    return ECANCELED
                case .initial:
                    guard let prelude = try? obfuscator.makePrelude() else {
                        phase = .failed
                        return EIO
                    }
                    let code = Self.transmit(prelude, to: socket.descriptor)
                    phase = code == 0 ? .sent : .failed
                    return code
                }
            }
            guard code == 0 else {
                if code != ECANCELED { fail(code) }
                return
            }
        }
        for datagram in datagrams {
            if let obfuscator {
                let wireDatagrams = datagram.withUnsafeBytes { obfuscator.seal($0) }
                for wire in wireDatagrams {
                    let code = Self.transmit(wire, to: socket.descriptor)
                    guard code == 0 else { return fail(code) }
                }
            } else {
                let code = Self.transmit(datagram, to: socket.descriptor)
                guard code == 0 else { return fail(code) }
            }
        }
    }

    private func fail(_ code: Int32) {
        if SocketAddress.isUnroutable(code) {
            if pathLost.claim() { sink.waiting(code) }
        } else if terminated.claim() {
            sink.failed(code)
        }
    }

    package func setReceiveDelayBudget(_ nanoseconds: UInt64) {
        receiver?.setDelayBudget(nanoseconds)
    }

    package func close() {
        terminated.claim()
        preludePhase.withLock { $0 = .failed }
        receiver?.stop()
        socket?.close()
    }

    private static func transmit(_ datagram: Data, to descriptor: Int32) -> Int32 {
        datagram.withUnsafeBytes { bytes in
            while true {
                if Darwin.send(descriptor, bytes.baseAddress, bytes.count, 0) >= 0 { return 0 }
                let code = errno
                if code == EINTR { continue }
                return droppedSendCodes.contains(code) ? 0 : code
            }
        }
    }
}
