//
//  UDPFlow.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "UDPFlow")

package actor UDPFlow {
    nonisolated private var flowID: ObjectIdentifier { ObjectIdentifier(self) }
    
    private weak var stack: TunnelStack?

    private weak var plane: UDPPlane?

    package nonisolated let flowKey: TunnelStack.UDPFlowKey
    package nonisolated let dstHost: String
    package nonisolated let sniffedHost: String?
    package nonisolated let isQUIC: Bool
    package nonisolated var dstPort: UInt16 { flowKey.destination.port }
    package nonisolated let configuration: ProxyConfiguration

    private struct Activity {
        var lastActivity: TimeInterval
        var replyCount: Int
    }
    private let activity = Mutex(Activity(lastActivity: MonotonicClock.now, replyCount: 0))

    package nonisolated var idleDeadline: TimeInterval {
        activity.withLock { a in
            a.lastActivity + (
                a.replyCount >= TunnelConstants.udpStreamMinReplies
                ? TunnelConstants.udpIdleTimeoutStream
                : TunnelConstants.udpIdleTimeoutUnreplied
            )
        }
    }

    package struct PressureSnapshot {
        package let idleFor: TimeInterval
        package let isAssured: Bool
    }

    package nonisolated func pressureSnapshot(now: TimeInterval) -> PressureSnapshot {
        activity.withLock { a in
            PressureSnapshot(
                idleFor: now - a.lastActivity,
                isAssured: a.replyCount >= TunnelConstants.udpStreamMinReplies
            )
        }
    }

    private enum Phase: PhaseTransitionable {
        case idle
        case dialing
        case established
        case closed

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .dialing),
                 (.dialing, .established):
                return true
            case (_, .closed):
                return old != .closed
            default:
                return false
            }
        }
    }
    private var phase: Phase = .idle

    @discardableResult
    private func transition(to new: Phase) -> Bool {
        guard Phase.transition(&phase, to: new) else { return false }
        if new == .established { requestRecord.establish() }
        if new == .closed {
            _closed.store(true, ordering: .relaxed)
            requestRecord.close()
        }
        return true
    }

    private enum Outbound {
        case direct(UDPTransport)
        case shadowsocks(session: ShadowsocksUDPSession, token: ShadowsocksUDPSession.Token)
        case multiplexer(any UDPMultiplexerStream)
        case proxy(ProxyConnection)
    }
    private var outbound: Outbound?

    private var sourcePortLease: UDPSourcePortTable.Lease?

    private var proxyClient: ProxyClient?

    private var rootTask: Task<Void, Never>?

    private nonisolated let _closed = Atomic<Bool>(false)
    package nonisolated var isClosed: Bool { _closed.load(ordering: .relaxed) }

    package nonisolated let routeTarget: RouteTarget

    private nonisolated let requestRecord: RequestLog.Record

    private nonisolated let trafficMeter: TrafficMeter

    private var bypass: Bool {
        let resolved = routeTarget.resolved(against: stack?.policy(for: flowKey.source.address).defaultRouteTarget ?? .direct)
        if case .direct = resolved { return true }
        return false
    }

    private var pendingData: [Data] = []
    private let ledger: UDPBufferLedger
    private var didWarnBufferDrop = false
    private var didWarnSendFailure = false

    private enum Job: Sendable {
        case send(Data)
        case drain([Data])
    }
    private let jobs: AsyncStream<Job>
    private nonisolated let jobContinuation: AsyncStream<Job>.Continuation

    private let failureReporter: ConnectionFailureReporter

    package init(
        stack: TunnelStack,
        plane: UDPPlane,
        ledger: UDPBufferLedger,
        flowKey: TunnelStack.UDPFlowKey,
        source: RequestSource,
        dstHost: String,
        sniffedHost: String? = nil,
        isQUIC: Bool = false,
        configuration: ProxyConfiguration,
        routeTarget: RouteTarget,
        ruleSetName: String?
    ) {
        self.stack = stack
        self.plane = plane
        self.ledger = ledger
        self.flowKey = flowKey
        self.dstHost = dstHost
        self.sniffedHost = sniffedHost
        self.isQUIC = isQUIC
        self.configuration = configuration
        self.routeTarget = routeTarget
        self.requestRecord = stack.requestLog.open(
            source: source,
            protocol: .udp,
            host: sniffedHost ?? dstHost,
            port: flowKey.destination.port,
            routeTarget: routeTarget,
            ruleSetName: ruleSetName
        )
        self.failureReporter = ConnectionFailureReporter(scope: .udp, logger: logger, record: requestRecord)
        self.trafficMeter = stack.openTrafficMeter(target: routeTarget, policy: stack.policy(for: source))
        (self.jobs, self.jobContinuation) = AsyncStream.makeStream(of: Job.self)
    }

    private func reportFailure(_ operation: String, error: Error) {
        failureReporter.report(operation: operation, endpoint: "\(flowKey)", error: error)
    }

    private func noteTransientSendFailure(_ error: Error) {
        guard phase != .closed, !didWarnSendFailure, AnywhereError.logLevel(of: error) != nil else { return }
        didWarnSendFailure = true
        logger.report(.udp, "Send failed", subject: "\(flowKey)", error: error, atMost: .warning, request: requestRecord.id)
    }

    private func handleProxySendError(_ error: Error, connection: ProxyConnection) async {
        guard phase != .closed else { return }
        if Self.isTerminalProxySendError(error, connection: connection) {
            reportFailure("Send", error: error)
            await closeAndRemove()
        } else {
            noteTransientSendFailure(error)
        }
    }

    nonisolated private static func isTerminalProxySendError(_ error: Error, connection: ProxyConnection) -> Bool {
        let root = AnywhereError.root(of: error)
        if case .quic(let quicError)? = root {
            switch quicError {
            case .handshakeFailed, .streamReset, .streamClosedWithError, .closed:
                return true
            case .datagramTooLarge, .datagramQueueFull, .connectionFailed, .streamFailed, .timedOut:
                return false
            }
        }
        if case .proxy(.hysteria, let failure)? = root {
            switch failure {
            case .authenticationRejected, .unsupported, .datagramTooLarge, .streamClosed:
                return true
            case .notReady, .connectionClosed, .tunnelRejected:
                return false
            default:
                return !connection.isConnected
            }
        }
        if case .proxy(.nowhere, let failure)? = root {
            switch failure {
            case .authenticationRejected, .protocolViolation, .datagramTooLarge, .streamClosed,
                    .flowRejected, .openTimeout:
                return true
            case .notReady, .connectionClosed, .packetTooLarge:
                return false
            default:
                return !connection.isConnected
            }
        }
        return !connection.isConnected
    }

    // MARK: - Uplink

    package func handleReceivedData(_ payloads: [Data]) {
        guard phase != .closed, !payloads.isEmpty else { return }
        activity.withLock { $0.lastActivity = MonotonicClock.now }

        var admitted: [Data] = []
        for payload in payloads {
            trafficMeter.addBytesOut(payload.count)
            requestRecord.addBytesOut(payload.count)

            switch phase {
            case .idle:
                bufferPayload(data: payload, payloadLength: payload.count)
                guard phase != .closed else { return }
                transition(to: .dialing)
                rootTask = Task { await self.run() }
            case .dialing:
                bufferPayload(data: payload, payloadLength: payload.count)
            case .established:
                if admit(bytes: payload.count) { admitted.append(payload) }
            case .closed:
                return
            }
        }
        enqueueSend(admitted)
    }

    private func enqueueSend(_ payloads: [Data]) {
        switch payloads.count {
        case 0: return
        case 1: jobContinuation.yield(.send(payloads[0]))
        default: jobContinuation.yield(.drain(payloads))
        }
    }

    private func bufferPayload(data: Data, payloadLength: Int) {
        guard admit(bytes: payloadLength) else { return }
        pendingData.append(data.prefix(payloadLength))
    }
    
    private func admit(bytes: Int) -> Bool {
        switch ledger.reserve(flow: flowID, handle: flowKey, bytes: bytes) {
        case .admitted(let victims):
            evictOthers(victims)
            return true
        case .selfEvicted(let victims):
            evictOthers(victims)
            logger.warning(.udp, "Uplink buffer full", subject: "\(flowKey)", request: requestRecord.id)
            requestRecord.setCloseReason(.pressure)
            close()
            Task { [plane] in await plane?.remove(self) }
            return false
        case .dropped:
            if !didWarnBufferDrop {
                didWarnBufferDrop = true
                logger.warning(.udp, "Uplink buffer full", subject: "\(flowKey)", request: requestRecord.id)
            }
            return false
        }
    }

    private func evictOthers(_ victims: [UDPBufferLedger.Victim]) {
        guard !victims.isEmpty else { return }
        Task { [plane] in await plane?.evictForBufferPressure(victims) }
    }

    private func flushBuffered() {
        guard !pendingData.isEmpty else { return }
        let buffered = pendingData
        pendingData.removeAll()
        jobContinuation.yield(.drain(buffered))
    }

    // MARK: - Root task / nursery

    private func run() async {
        await withDiscardingTaskGroup { group in
            group.addTask { await self.runLifecycle() }
            group.addTask { await self.runSendLoop() }
        }
    }

    private func runSendLoop() async {
        for await job in self.jobs {
            switch job {
            case .send(let payload):
                await runSend(payload)
                ledger.release(flow: flowID, bytes: payload.count)
            case .drain(let payloads):
                for payload in payloads {
                    await runSend(payload)
                    ledger.release(flow: flowID, bytes: payload.count)
                }
            }
        }
    }

    private func runSend(_ payload: Data) async {
        guard phase != .closed, let outbound else { return }
        switch outbound {
        case .direct(let transport):
            do { try await transport.send(payload) } catch { noteTransientSendFailure(error) }
        case .shadowsocks(let session, let token):
            do {
                try await session.send(token: token, dstHost: dstHost, dstPort: dstPort, payload: payload)
            } catch {
                noteTransientSendFailure(error)
            }
        case .multiplexer(let stream):
            do { try await stream.send(data: payload) } catch { noteTransientSendFailure(error) }
        case .proxy(let connection):
            do { try await connection.send(payload) } catch { await handleProxySendError(error, connection: connection) }
        }
    }

    // MARK: - Lifecycle (dial → receive)

    private func runLifecycle() async {
        if bypass {
            await runDirectLifecycle()
            return
        }

        let hasChain = configuration.chain != nil && !configuration.chain!.isEmpty

        if !hasChain {
            let isDefaultConfiguration = stack?.isDefaultConfiguration(configuration.id) ?? false
            if isDefaultConfiguration, let pool = await plane?.multiplexerPool {
                guard phase != .closed else { return }
                await runMultiplexerLifecycle(pool: pool)
                return
            }
            if configuration.outboundProtocol == .shadowsocks {
                await runShadowsocksLifecycle()
                return
            }
        }

        await runProxyClientLifecycle()
    }

    private func establish(_ newOutbound: Outbound) -> Bool {
        guard transition(to: .established) else { return false }
        outbound = newOutbound
        flushBuffered()
        return true
    }

    // MARK: Direct

    private func runDirectLifecycle() async {
        guard phase != .closed else { return }
        sourcePortLease = plane?.sourcePorts.lease(for: flowKey.source)
        let transport = UDPTransport(
            host: dstHost,
            port: dstPort,
            resolution: .localRequests,
            sourcePort: sourcePortLease?.port
        )

        let connectError: Error?
        do {
            try await transport.connect()
            connectError = nil
        } catch {
            connectError = error
        }
        guard phase != .closed else {
            transport.cancel()
            return
        }

        if let connectError {
            reportFailure("Connect", error: connectError)
            await closeAndRemove()
            return
        }

        guard establish(.direct(transport)) else {
            transport.cancel()
            return
        }

        do {
            while true {
                let datagram = try await transport.receive()
                handleProxyData(datagram)
            }
        } catch {
            await receiveClosed(operation: "Receive", error: error)
        }
    }

    // MARK: Multiplexer

    private func runMultiplexerLifecycle(pool: any UDPMultiplexerPool) async {
        let result: Result<any UDPMultiplexerStream, Error>
        do {
            result = .success(try await pool.acquireUDPStream(
                host: dstHost, port: dstPort, sourceAddress: "udp:\(flowKey.source.address):\(flowKey.source.port)"))
        } catch {
            result = .failure(error)
        }
        guard phase != .closed else {
            if case .success(let stream) = result { stream.close() }
            return
        }

        switch result {
        case .success(let stream):
            guard !stream.closed else {
                await closeAndRemove()
                return
            }
            guard establish(.multiplexer(stream)) else {
                stream.close()
                return
            }

            do {
                while let data = try await stream.receive() {
                    handleProxyData(data)
                }
                await receiveClosed(operation: "Multiplexer", error: nil)
            } catch {
                await receiveClosed(operation: "Multiplexer", error: error)
            }

        case .failure(let error):
            reportFailure("Connect", error: error)
            await closeAndRemove()
        }
    }

    // MARK: Shadowsocks

    private func runShadowsocksLifecycle() async {
        guard let plane else {
            await closeAndRemove()
            return
        }

        let sessionResult = await plane.shadowsocksSession(for: configuration)
        guard phase != .closed else { return }
        let session: ShadowsocksUDPSession
        switch sessionResult {
        case .success(let s):
            session = s
        case .failure(let error):
            reportFailure("SS session", error: error)
            await closeAndRemove()
            return
        }

        let (token, stream) = await session.register(dstHost: dstHost, dstPort: dstPort)
        guard establish(.shadowsocks(session: session, token: token)) else {
            await session.unregister(token: token)
            return
        }

        do {
            for try await data in stream {
                handleProxyData(data)
            }
        } catch {
            await receiveClosed(operation: "Receive", error: error)
        }
    }

    // MARK: ProxyClient

    private func runProxyClientLifecycle() async {
        guard phase != .closed else { return }

        let client = ProxyClient(
            configuration: configuration,
            isDefaultProxy: stack?.isDefaultConfiguration(configuration.id) ?? false
        )
        self.proxyClient = client

        let result: Result<ProxyConnection, Error>
        do {
            result = .success(try await client.connectUDP(to: dstHost, port: dstPort))
        } catch {
            result = .failure(error)
        }
        guard phase != .closed else {
            if case .success(let connection) = result { connection.cancel() }
            return
        }

        switch result {
        case .success(let proxyConnection):
            guard establish(.proxy(proxyConnection)) else {
                proxyConnection.cancel()
                return
            }

            do {
                while let data = try await proxyConnection.receive() {
                    handleProxyData(data)
                }
                await receiveClosed(operation: "Receive", error: nil)
            } catch {
                await receiveClosed(operation: "Receive", error: error)
            }

        case .failure(let error):
            reportFailure("Connect", error: error)
            await closeAndRemove()
        }
    }

    // MARK: - Downlink

    private func handleProxyData(_ data: Data) {
        guard phase != .closed else { return }
        activity.withLock {
            $0.lastActivity = MonotonicClock.now
            $0.replyCount += 1
        }

        trafficMeter.addBytesIn(data.count)
        requestRecord.addBytesIn(data.count)

        stack?.writeOutboundUDP(data, from: flowKey.destination, to: flowKey.source)
    }

    private func receiveClosed(operation: String, error: Error?) async {
        guard phase != .closed else { return }
        if let error, !AnywhereError.isPeerClose(error) {
            reportFailure(operation, error: error)
        }
        await closeAndRemove()
    }

    // MARK: - Close / teardown

    private func closeAndRemove() async {
        close()
        await plane?.remove(self)
    }

    package func close() {
        guard transition(to: .closed) else { return }
        teardown()
    }

    package func evict() {
        requestRecord.setCloseReason(.pressure)
        close()
    }

    private func teardown() {
        jobContinuation.finish()

        let doomed = outbound
        outbound = nil
        let client = proxyClient
        proxyClient = nil
        pendingData.removeAll()
        ledger.releaseAll(flow: flowID)

        switch doomed {
        case .direct(let transport):
            transport.cancel()
        case .shadowsocks(let session, let token):
            Task { await session.unregister(token: token) }
        case .multiplexer(let stream):
            stream.close()
        case .proxy(let connection):
            connection.cancel()
        case nil:
            break
        }
        client?.cancel()
        sourcePortLease?.release()
        sourcePortLease = nil

        rootTask?.cancel()
        rootTask = nil
    }
}
