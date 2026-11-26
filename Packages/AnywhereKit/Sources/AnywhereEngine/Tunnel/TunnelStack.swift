//
//  TunnelStack.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation
import Synchronization
import NetworkExtension
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "TunnelStack")

// MARK: - Traffic Accounting

package nonisolated struct TrafficByteCounts {
    package struct ByteCounts: Sendable {
        package var bytesIn: Int64 = 0
        package var bytesOut: Int64 = 0
    }

    package var routes: [RouteTarget: ByteCounts] = [:]

    package var totalBytesIn: Int64 { routes.values.reduce(0) { $0 + $1.bytesIn } }
    package var totalBytesOut: Int64 { routes.values.reduce(0) { $0 + $1.bytesOut } }

    package mutating func add(bytesIn byteCount: Int64, target: RouteTarget) {
        routes[target, default: ByteCounts()].bytesIn += byteCount
    }

    package mutating func add(bytesOut byteCount: Int64, target: RouteTarget) {
        routes[target, default: ByteCounts()].bytesOut += byteCount
    }

    package mutating func add(_ counts: ByteCounts, target: RouteTarget) {
        guard counts.bytesIn != 0 || counts.bytesOut != 0 else { return }
        routes[target, default: ByteCounts()].bytesIn += counts.bytesIn
        routes[target, default: ByteCounts()].bytesOut += counts.bytesOut
    }
}

package nonisolated final class TrafficMeter: Sendable {
    fileprivate final class Cell: Sendable {
        let target: RouteTarget
        let bytesIn = Atomic<Int64>(0)
        let bytesOut = Atomic<Int64>(0)

        init(target: RouteTarget) {
            self.target = target
        }

        var counts: TrafficByteCounts.ByteCounts {
            TrafficByteCounts.ByteCounts(
                bytesIn: bytesIn.load(ordering: .relaxed),
                bytesOut: bytesOut.load(ordering: .relaxed)
            )
        }
    }

    private let cell: Cell
    private let ledger: TrafficLedger

    fileprivate init(cell: Cell, ledger: TrafficLedger) {
        self.cell = cell
        self.ledger = ledger
    }

    deinit {
        ledger.settle(cell)
    }

    package func addBytesIn(_ count: Int) {
        cell.bytesIn.wrappingAdd(Int64(count), ordering: .relaxed)
    }

    package func addBytesOut(_ count: Int) {
        cell.bytesOut.wrappingAdd(Int64(count), ordering: .relaxed)
    }
}

package nonisolated final class TrafficLedger: Sendable {
    private struct State {
        var settled = TrafficByteCounts()
        var live: [ObjectIdentifier: TrafficMeter.Cell] = [:]
    }

    private let state = Mutex(State())

    package func open(target: RouteTarget) -> TrafficMeter {
        let cell = TrafficMeter.Cell(target: target)
        state.withLock { $0.live[ObjectIdentifier(cell)] = cell }
        return TrafficMeter(cell: cell, ledger: self)
    }

    package func add(bytesIn byteCount: Int64, target: RouteTarget) {
        state.withLock { $0.settled.add(bytesIn: byteCount, target: target) }
    }

    package func add(bytesOut byteCount: Int64, target: RouteTarget) {
        state.withLock { $0.settled.add(bytesOut: byteCount, target: target) }
    }

    fileprivate func settle(_ cell: TrafficMeter.Cell) {
        state.withLock { state in
            state.live.removeValue(forKey: ObjectIdentifier(cell))
            state.settled.add(cell.counts, target: cell.target)
        }
    }

    package func snapshot() -> TrafficByteCounts {
        state.withLock { state in
            var counts = state.settled
            for cell in state.live.values {
                counts.add(cell.counts, target: cell.target)
            }
            return counts
        }
    }

    package func reset() {
        state.withLock { state in
            state.settled = TrafficByteCounts()
            for cell in state.live.values {
                cell.bytesIn.store(0, ordering: .relaxed)
                cell.bytesOut.store(0, ordering: .relaxed)
            }
        }
    }
}

// MARK: - TCP Connection Table

package nonisolated struct TCPConnectionTable {
    package private(set) var connections: [ObjectIdentifier: TCPConnection] = [:] {
        didSet { FlowGauge.publishTCPTable(connections.count) }
    }

    package var count: Int { connections.count }

    package mutating func insert(_ connection: TCPConnection) {
        connections[ObjectIdentifier(connection)] = connection
    }

    package mutating func remove(_ id: ObjectIdentifier) {
        connections.removeValue(forKey: id)
    }

    package mutating func removeAll() {
        for connection in connections.values { connection.closeRequestRecord() }
        connections.removeAll()
    }
}

// MARK: - TunnelStack

package actor TunnelStack {
    package var ipStack: IPStack?
    package nonisolated let dataPlaneGeneration = Atomic<UInt64>(0)

    package var udpPlane: UDPPlane!

    package private(set) var planeCommands: AsyncStream<UDPPlaneCommand>
    private var planeCommandContinuation: AsyncStream<UDPPlaneCommand>.Continuation

    package var rootTask: Task<Void, Never>?

    package enum NurseryJob {
        case deferredRestart(configuration: ProxyConfiguration, revalidateMode: Bool, delay: TimeInterval, generation: Int)
    }
    package private(set) var nurseryJobs: AsyncStream<NurseryJob>
    package var nurseryJobContinuation: AsyncStream<NurseryJob>.Continuation

    package var packetFlow: NEPacketTunnelFlow?
    package var configuration: ProxyConfiguration?

    package struct OutputBufferState {
        package var generation: UInt64 = 0
        package var writer: PacketFlowWriter?
        package var packets: [OutboundPacket] = []
        package var waiter: CheckedContinuation<Void, Never>?

        package var hasWritable: Bool { writer != nil && !packets.isEmpty }

        package mutating func takeWaiter() -> CheckedContinuation<Void, Never>? {
            defer { waiter = nil }
            return waiter
        }

        package mutating func take(_ packets: inout [OutboundPacket]) -> PacketFlowWriter? {
            guard let writer, !self.packets.isEmpty else { return nil }
            swap(&packets, &self.packets)
            return writer
        }
    }
    package let outputBuffer = Mutex(OutputBufferState())
    
    package func purgeOutputBuffer() {
        outputBuffer.withLock { buffer in
            buffer.generation = dataPlaneGeneration.load(ordering: .acquiring)
            buffer.packets.removeAll(keepingCapacity: true)
        }
    }

    package func attachPacketFlow(_ packetFlow: NEPacketTunnelFlow?) {
        self.packetFlow = packetFlow
        let writer = packetFlow.map(PacketFlowWriter.init)
        outputBuffer.withLock { $0.writer = writer }
    }

    package var settings = TunnelSettings()

    package var proxyMode: ProxyMode = .routed

    package var networkContext = NetworkContext()

    private let _mitmEnabled = Atomic<Bool>(false)
    package nonisolated var mitmEnabled: Bool { _mitmEnabled.load(ordering: .relaxed) }
    package nonisolated let mitmPolicy = MITMRewritePolicy()
    package nonisolated let mitmUpstreamALPNCache = MITMUpstreamALPNCache()
    private let _mitmLeafCache = Mutex<MITMLeafCertificateCache?>(nil)
    package nonisolated let mitmCertificateStore = MITMCertificateStore()

    package nonisolated func mitmLeafCacheCreatingIfNeeded() throws(AnywhereError) -> MITMLeafCertificateCache {
        try _mitmLeafCache.withLock { (cache) throws(AnywhereError) in
            if let cache { return cache }
            let made = try MITMLeafCertificateCache(store: mitmCertificateStore)
            cache = made
            return made
        }
    }

    // MARK: - Lifecycle State

    package private(set) var phase: TunnelPhase = .idle

    package nonisolated let publishedPhase = Atomic<TunnelPhase>(.idle)

    package nonisolated let ipStackAbortContext = Atomic<IPStackAbortContext>(.none)

    @discardableResult
    package func transition(to new: TunnelPhase) -> Bool {
        let old = phase
        guard TunnelPhase.transition(&phase, to: new) else {
            if new != .starting {
                logger.error(.tunnelStack, "Invalid transition: \(old) → \(new)")
            }
            return false
        }
        publishedPhase.store(new, ordering: .relaxed)
        return true
    }

    package private(set) var startEpoch: UInt64 = 0

    package func claimStartEpoch() -> UInt64 {
        startEpoch += 1
        return startEpoch
    }

    package var lastRestartTime: TimeInterval = 0
    package var deferredRestartGeneration = 0
    package var deferredRestartScheduled = false
    package var stopWaiters: [CheckedContinuation<Void, Never>] = []

    package var ipStackTick: Task<Void, Never>?
    
    package var dataPlaneUp = false
    
    package nonisolated let liveIPStack = Mutex<IPStack?>(nil)

    package nonisolated let asleep = Atomic<Bool>(false)

    package nonisolated let udpCleanupSource = Mutex<UDPCleanupSource?>(nil)

    package nonisolated let tcpIdleSweepRegistration = Mutex<DeadlineRegistration?>(nil)
    package nonisolated let tcpIdleSweepArmed = Atomic<TimeInterval>(.infinity)

    package nonisolated let datagramIntake = Mutex<AsyncInbox<[InboundDatagram]>?>(nil)

    package nonisolated let trafficLedger = TrafficLedger()
    package nonisolated func openTrafficMeter(target: RouteTarget, policy: SourcePolicy) -> TrafficMeter {
        trafficLedger.open(target: target.resolved(against: policy.defaultRouteTarget))
    }
    package nonisolated func addBytesIn(_ n: Int64, target: RouteTarget, policy: SourcePolicy) {
        trafficLedger.add(bytesIn: n, target: target.resolved(against: policy.defaultRouteTarget))
    }
    package nonisolated func addBytesOut(_ n: Int64, target: RouteTarget, policy: SourcePolicy) {
        trafficLedger.add(bytesOut: n, target: target.resolved(against: policy.defaultRouteTarget))
    }
    package nonisolated func byteCountsSnapshot() -> TrafficByteCounts {
        trafficLedger.snapshot()
    }
    package nonisolated func resetByteCounts() {
        trafficLedger.reset()
    }

    // MARK: - Log Buffer

    private let logEntries = Mutex<[TunnelLogEntry]>([])

    package nonisolated func appendLog(_ event: LogEvent) {
        let now = CFAbsoluteTimeGetCurrent()
        let entry = TunnelLogEntry(timestamp: now, event: event)
        logEntries.withLock { entries in
            if let index = entries.lastIndex(where: { $0.isRepeat(of: entry) }) {
                entries.remove(at: index)
            }
            entries.append(entry)
            Self.compactLogs(&entries, now: now)
        }
    }

    package nonisolated func fetchLogs() -> [TunnelLogEntry] {
        let now = CFAbsoluteTimeGetCurrent()
        return logEntries.withLock { entries in
            Self.compactLogs(&entries, now: now)
            return entries
        }
    }

    private static func compactLogs(_ entries: inout [TunnelLogEntry], now: CFAbsoluteTime) {
        let cutoff = now - TunnelConstants.logRetentionInterval
        entries.removeAll { $0.timestamp < cutoff }
        if entries.count > TunnelConstants.logMaxEntries {
            entries.removeFirst(entries.count - TunnelConstants.logMaxEntries)
        }
    }

    // MARK: - UDP Config Snapshot
    
    package final class UDPConfig: Sendable {
        package let configuration: ProxyConfiguration?
        package let configurationID: UUID?
        package let hostPolicy: SourcePolicy
        package let remotePolicy: SourcePolicy
        package let devicePolicies: [AnywhereIP.IPAddress: SourcePolicy]
        package let loadedRuleScope: DomainRouter.Scope?
        package let interceptExemptDNSServers: Set<String>
        package let syntheticAddressExcludedDomains: DomainSuffixSet

        package init(
            configuration: ProxyConfiguration?,
            configurationID: UUID?,
            hostPolicy: SourcePolicy,
            remotePolicy: SourcePolicy,
            devicePolicies: [AnywhereIP.IPAddress: SourcePolicy],
            loadedRuleScope: DomainRouter.Scope?,
            interceptExemptDNSServers: Set<String>,
            syntheticAddressExcludedDomains: DomainSuffixSet
        ) {
            self.configuration = configuration
            self.configurationID = configurationID
            self.hostPolicy = hostPolicy
            self.remotePolicy = remotePolicy
            self.devicePolicies = devicePolicies
            self.loadedRuleScope = loadedRuleScope
            self.interceptExemptDNSServers = interceptExemptDNSServers
            self.syntheticAddressExcludedDomains = syntheticAddressExcludedDomains
        }

        package func policy(for address: AnywhereIP.IPAddress, isRemote: Bool) -> SourcePolicy {
            guard isRemote else { return hostPolicy }
            return devicePolicies[address] ?? remotePolicy
        }

        package func honorsRejectMarks(_ policy: SourcePolicy) -> Bool {
            policy.ruleScope != nil && policy.ruleScope == loadedRuleScope
        }
    }

    private static let idlePolicy = SourcePolicy(
        proxyMode: .routed,
        defaultRouteTarget: .direct,
        blockUDP: false,
        quicPolicy: .blocked,
        blockWebRTC: true,
        mitmEnabled: false,
        preventDNSLeak: false
    )

    private let _udpConfig = Mutex(
        UDPConfig(
            configuration: nil,
            configurationID: nil,
            hostPolicy: idlePolicy,
            remotePolicy: idlePolicy,
            devicePolicies: [:],
            loadedRuleScope: nil,
            interceptExemptDNSServers: [],
            syntheticAddressExcludedDomains: DomainSuffixSet([])
        )
    )

    package nonisolated func udpConfig() -> UDPConfig { _udpConfig.withLock { $0 } }

    package nonisolated func policy(for source: RequestSource) -> SourcePolicy {
        udpConfig().policy(for: source.origin.source.address, isRemote: source.isRemote)
    }

    package nonisolated func policy(for address: AnywhereIP.IPAddress) -> SourcePolicy {
        policy(for: address, in: udpConfig())
    }

    package nonisolated func policy(for address: AnywhereIP.IPAddress, in udpConfig: UDPConfig) -> SourcePolicy {
        guard !udpConfig.devicePolicies.isEmpty || udpConfig.remotePolicy != udpConfig.hostPolicy else {
            return udpConfig.hostPolicy
        }
        return udpConfig.policy(for: address, isRemote: sourceClassifier.isRemote(address))
    }

    package nonisolated func isDefaultConfiguration(_ id: UUID) -> Bool {
        udpConfig().configurationID == id
    }

    private var gatewayDeviceSettings: [GatewayDeviceSettings] {
        settings.gatewayEnabled ? settings.gatewayDeviceSettings : []
    }

    private func makePolicy(proxyMode: ProxyMode, allowsMITM: Bool) -> SourcePolicy {
        let appliesMITMAndPurify = proxyMode.appliesMITMAndPurify
        return SourcePolicy(
            proxyMode: proxyMode,
            defaultRouteTarget: proxyMode.sendsDirectly ? .direct : (configuration.map { .proxy($0.id) } ?? .direct),
            blockUDP: appliesMITMAndPurify && settings.blockUDP,
            quicPolicy: appliesMITMAndPurify ? settings.quicPolicy : .unblocked,
            blockWebRTC: appliesMITMAndPurify && settings.blockWebRTC,
            mitmEnabled: appliesMITMAndPurify && allowsMITM && mitmEnabled,
            preventDNSLeak: proxyMode.enforcedPreventDNSLeak ?? (!appliesMITMAndPurify || settings.preventDNSLeak)
        )
    }

    package var hostPolicy: SourcePolicy {
        makePolicy(proxyMode: proxyMode, allowsMITM: true)
    }

    private var devicePolicies: [AnywhereIP.IPAddress: SourcePolicy] {
        var policies: [AnywhereIP.IPAddress: SourcePolicy] = [:]
        for device in gatewayDeviceSettings {
            guard let address = SourcePolicy.ipv4Address(device.address) else { continue }
            policies[address] = makePolicy(proxyMode: device.proxyMode ?? proxyMode, allowsMITM: device.mitmEnabled)
        }
        return policies
    }

    package var loadedRuleScope: DomainRouter.Scope? {
        Self.loadedRuleScope(settings: settings, hostProxyMode: proxyMode)
    }

    package static func loadedRuleScope(settings: TunnelSettings, hostProxyMode: ProxyMode) -> DomainRouter.Scope? {
        let deviceProxyModes = settings.gatewayEnabled ? settings.gatewayDeviceSettings.compactMap(\.proxyMode) : []
        return SourcePolicy.widestRuleScope(of: [hostProxyMode] + deviceProxyModes)
    }

    private var mitmMayApply: Bool {
        proxyMode.appliesMITMAndPurify || gatewayDeviceSettings.contains {
            $0.mitmEnabled && ($0.proxyMode ?? proxyMode).appliesMITMAndPurify
        }
    }

    package func publishUDPConfig() {
        let snapshot = UDPConfig(
            configuration: configuration,
            configurationID: configuration?.id,
            hostPolicy: hostPolicy,
            remotePolicy: makePolicy(proxyMode: proxyMode, allowsMITM: false),
            devicePolicies: devicePolicies,
            loadedRuleScope: loadedRuleScope,
            interceptExemptDNSServers: settings.interceptExemptDNSServers,
            syntheticAddressExcludedDomains: DomainSuffixSet(settings.syntheticAddressExcludedDomainSuffixes)
        )
        _udpConfig.withLock { $0 = snapshot }
        requestLog.setDefaultRouteTargets(
            host: snapshot.hostPolicy.defaultRouteTarget,
            devices: snapshot.devicePolicies.mapValues(\.defaultRouteTarget)
        )
    }

    private let _reflectionEnabled = Atomic<Bool>(false)
    package nonisolated var reflectionEnabled: Bool { _reflectionEnabled.load(ordering: .relaxed) }

    package func publishOutboundRoutingContext(configuration: ProxyConfiguration?) {
        let hostPolicy = hostPolicy
        OutboundConnector.setRoutingContext(OutboundConnector.RoutingContext(
            domainRouter: domainRouter,
            requestLog: requestLog,
            ruleScope: hostPolicy.ruleScope,
            defaultRouteTarget: hostPolicy.defaultRouteTarget,
            defaultConfiguration: configuration,
            preventDNSLeak: hostPolicy.preventDNSLeak
        ))
    }

    package func publishReflectionEnabled() {
        _reflectionEnabled.store(settings.reflectionEnabled, ordering: .relaxed)
    }

    private let _gatewayEnabled = Atomic<Bool>(false)
    package nonisolated var gatewayEnabled: Bool { _gatewayEnabled.load(ordering: .relaxed) }

    private let _gatewayMITMProfileServerEnabled = Atomic<Bool>(false)
    package nonisolated var gatewayMITMProfileServerEnabled: Bool {
        _gatewayMITMProfileServerEnabled.load(ordering: .relaxed)
    }

    package func publishGatewayEnabled() {
        _gatewayEnabled.store(settings.gatewayEnabled, ordering: .relaxed)
        _gatewayMITMProfileServerEnabled.store(
            settings.gatewayEnabled && settings.gatewayMITMProfileServerEnabled,
            ordering: .relaxed
        )
    }

    package struct UDPFlowKey: Hashable, CustomStringConvertible {
        package let source: IPEndpoint
        package let destination: IPEndpoint

        package init(_ datagram: InboundDatagram) {
            source = datagram.source
            destination = datagram.destination
        }

        package var description: String {
            "\(source)-\(destination)"
        }

        package var origin: RequestOrigin {
            RequestOrigin(transport: .udp, source: source, destination: destination)
        }
    }

    package nonisolated let domainRouter: DomainRouter

    package nonisolated let processResolver: SourceProcessResolver
    package nonisolated let sourceClassifier = SourceClassifier()
    package nonisolated let requestLog: RequestLog
    package nonisolated let remoteDevices: RemoteDeviceRegistry

    package nonisolated let tcpBufferLedger = TCPBufferLedger(budget: TunnelConstants.tcpGlobalBufferBudget)

    package nonisolated let tcpPressureLog = Mutex(PressureEventThrottle(scope: .tcp, message: "Connection table full"))
    package nonisolated let tcpConnections = Mutex(TCPConnectionTable())
    package nonisolated let quicFallback = QUICFallbackTracker()

    package nonisolated func removeTCPConnection(_ id: ObjectIdentifier) {
        tcpConnections.withLock { $0.remove(id) }
    }

    package nonisolated let syntheticAddressPool: SyntheticAddressPool

    package nonisolated let connectionRouter: ConnectionRouter

    package init() {
        let syntheticAddressPool = SyntheticAddressPool()
        let domainRouter = DomainRouter()
        self.syntheticAddressPool = syntheticAddressPool
        self.domainRouter = domainRouter
        self.connectionRouter = ConnectionRouter(syntheticAddressPool: syntheticAddressPool, domainRouter: domainRouter)
        let processResolver = SourceProcessResolver()
        self.processResolver = processResolver
        let remoteDevices = RemoteDeviceRegistry()
        self.remoteDevices = remoteDevices
        self.requestLog = RequestLog(processResolver: processResolver, remoteDevices: remoteDevices)
        let (commandStream, commandContinuation) = AsyncStream.makeStream(of: UDPPlaneCommand.self)
        self.planeCommands = commandStream
        self.planeCommandContinuation = commandContinuation
        (self.nurseryJobs, self.nurseryJobContinuation) = AsyncStream.makeStream(of: NurseryJob.self)
        let (reapplyStream, reapplyContinuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
        self.reapplySettingsState = Mutex((stream: reapplyStream, continuation: reapplyContinuation))
    }

    package func submitPlaneCommand(_ command: UDPPlaneCommand) {
        planeCommandContinuation.yield(command)
    }

    package func finishPlaneCommands() {
        planeCommandContinuation.finish()
    }

    package func makeFreshDutyCycleStreams() {
        planeCommandContinuation.finish()
        (planeCommands, planeCommandContinuation) = AsyncStream.makeStream(of: UDPPlaneCommand.self)
        nurseryJobContinuation.finish()
        (nurseryJobs, nurseryJobContinuation) = AsyncStream.makeStream(of: NurseryJob.self)

        let (reapplyStream, reapplyContinuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
        let staleReapply: AsyncStream<Void>.Continuation = reapplySettingsState.withLock { current in
            let stale = current.continuation
            current = (stream: reapplyStream, continuation: reapplyContinuation)
            return stale
        }
        staleReapply.finish()
    }

    private nonisolated let reapplySettingsState: Mutex<(stream: AsyncStream<Void>, continuation: AsyncStream<Void>.Continuation)>

    package nonisolated var reapplySettingsSignal: AsyncStream<Void> {
        reapplySettingsState.withLock { $0.stream }
    }

    package nonisolated func requestReapplyTunnelSettings() {
        reapplySettingsState.withLock { $0.continuation }.yield(())
    }

    // MARK: - Runtime Configuration

    package func configureRuntime(
        for configuration: ProxyConfiguration,
        precompiledRouting: DomainRouter.CompiledRouting? = nil
    ) {
        settings = TunnelSettings.load()
        DNSHosts.shared.invalidate()
        proxyMode = Self.effectiveProxyMode(settings: settings, network: networkContext)

        loadMITMSetting()

        ConnectionMetrics.shared.setDefaultServer(configuration.id)

        publishUDPConfig()
        publishReflectionEnabled()
        publishGatewayEnabled()
        publishOutboundRoutingContext(configuration: configuration)

        if let scope = loadedRuleScope {
            if let precompiledRouting, precompiledRouting.scope == scope {
                domainRouter.install(precompiledRouting)
            } else {
                domainRouter.loadRoutingConfiguration(scope: scope)
            }
        } else {
            domainRouter.reset()
        }
    }

    package static func effectiveProxyMode(settings: TunnelSettings, network: NetworkContext) -> ProxyMode {
        if settings.gatewayDetectionEnabled, network.isBehindGateway {
            return .strictDirect
        }
        if network.isWiFi, let ssid = network.ssid, let proxyMode = settings.ssidProxyModes[ssid] {
            return proxyMode
        }
        if network.isCellular, let proxyMode = settings.cellularProxyMode {
            return proxyMode
        }
        return settings.baseProxyMode
    }

    package func computeEffectiveProxyMode() -> ProxyMode {
        Self.effectiveProxyMode(settings: settings, network: networkContext)
    }

    package func loadMITMSetting() {
        guard mitmMayApply,
              let data = AWCore.getMITMData(),
              let snapshot = MITMBinaryReader.decode(data),
              snapshot.enabled else {
            _mitmEnabled.store(false, ordering: .relaxed)
            mitmPolicy.reset()
            return
        }
        if mitmCertificateStore.reloadCA() {
            _mitmLeafCache.withLock { $0 = nil }
        }
        guard mitmCertificateStore.isCATrusted() else {
            logger.error(.mitm, "Root certificate not trusted")
            _mitmEnabled.store(false, ordering: .relaxed)
            mitmPolicy.reset()
            return
        }
        _mitmEnabled.store(true, ordering: .relaxed)
        mitmPolicy.load(ruleSets: snapshot.ruleSets)
    }
}
