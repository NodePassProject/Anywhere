//
//  PacketTunnelProvider.swift
//  Anywhere
//
//  Created by NodePassProject on 1/23/26.
//

import AnywhereCore
import NetworkExtension
import Network
import Synchronization
#if os(iOS)
import WidgetKit
#endif

nonisolated private let logger = AnywhereLogger(category: "PacketTunnelProvider")

open nonisolated class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let tunnelStack = TunnelStack()
    private let statsRecorder = StatsRecorder()

    private let pathMonitorBridge = PathMonitorConcurrencyBridge()

    private enum Phase: PhaseTransitionable {
        case idle
        case starting
        case running
        case stopping
        case stopped

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .starting),
                 (.stopped, .starting),
                 (.starting, .running),
                 (.starting, .stopped),
                 (.idle, .stopping),
                 (.starting, .stopping),
                 (.running, .stopping),
                 (.stopped, .stopping),
                 (.stopping, .stopped):
                return true
            default:
                return false
            }
        }
    }
    private struct ProviderState: PhaseHolding {
        var phase: Phase = .idle
        var rootTask: Task<Void, Never>?
        var claimGeneration: UInt64 = 0
    }
    private let providerState = Mutex(ProviderState())

    // MARK: - Tunnel Lifecycle

    open override func startTunnel(options: [String : NSObject]? = nil) async throws {
        enum Claim { case proceed(UInt64), alreadyUp, superseded }
        let claim: Claim = providerState.withLock { state in
            switch state.phase {
            case .idle, .stopped:
                state.transition(to: .starting)
                state.claimGeneration += 1
                return .proceed(state.claimGeneration)
            case .starting, .running:
                return .alreadyUp
            case .stopping:
                return .superseded
            }
        }
        let myClaim: UInt64
        switch claim {
        case .proceed(let generation):
            myClaim = generation
        case .alreadyUp:
            return
        case .superseded:
            throw AnywhereError.tunnel(.sessionUnavailable)
        }

        guard let configuration = resolveStartConfiguration() else {
            let error = AnywhereError.tunnel(.invalidConfiguration)
            logger.report(.vpn, "Start failed", error: error)
            releaseStartClaim(myClaim)
            throw error
        }

        do {
            try await applyTunnelSettings()
        } catch {
            let wrapped = AnywhereError.tunnel(.settingsApplyFailed(underlying: error))
            logger.report(.vpn, "Start failed", error: wrapped)
            releaseStartClaim(myClaim)
            throw wrapped
        }

        guard providerState.withLock({ $0.phase == .starting && $0.claimGeneration == myClaim }) else {
            throw AnywhereError.tunnel(.sessionUnavailable)
        }

#if os(iOS)
        ControlCenter.shared.reloadControls(ofKind: "com.argsment.Anywhere.Widget.VPNToggle")
#endif

        let stackStarted = await tunnelStack.start(packetFlow: packetFlow, configuration: configuration)

        var installed: Bool = providerState.withLock { state in
            guard state.claimGeneration == myClaim, stackStarted,
                  state.transition(to: .running) else { return false }
            return true
        }
        if installed {
            enum Install { case adopted, taskAlreadyPresent, superseded }
            let rootTask = Task { await self.run() }
            let outcome: Install = providerState.withLock { state in
                guard state.phase == .running, state.claimGeneration == myClaim else { return .superseded }
                guard state.rootTask == nil else { return .taskAlreadyPresent }
                state.rootTask = rootTask
                return .adopted
            }
            switch outcome {
            case .adopted:
                startStatsRecorder(claim: myClaim)
            case .taskAlreadyPresent:
                rootTask.cancel()
                startStatsRecorder(claim: myClaim)
            case .superseded:
                rootTask.cancel()
                installed = false
            }
        }
        guard installed else {
            releaseStartClaim(myClaim)
            if stackStarted {
                await tunnelStack.stop()
            }
            throw AnywhereError.tunnel(.sessionUnavailable)
        }
    }

    private func startStatsRecorder(claim: UInt64) {
        statsRecorder.start { [tunnelStack] in
            return StatsRecorder.RawValues(
                byteCounts: tunnelStack.byteCountsSnapshot(),
                tcpConnectionCount: FlowGauge.tcpTable,
                udpConnectionCount: FlowGauge.udpTable,
                memoryBytes: Self.memoryFootprint()
            )
        }
        let stillRunning = providerState.withLock { $0.phase == .running && $0.claimGeneration == claim }
        if !stillRunning {
            statsRecorder.stop()
        }
    }

    @discardableResult
    private func releaseStartClaim(_ claim: UInt64) -> Bool {
        providerState.withLock { state in
            guard state.claimGeneration == claim else { return false }
            if state.phase == .starting { state.transition(to: .stopped) }
            return true
        }
    }

    private func resolveStartConfiguration() -> ProxyConfiguration? {
        do {
            return try ActiveConfiguration.load()
        } catch {
            logger.report(.store, error: AnywhereError.store(.corrupted(.configurations, detail: AnywhereError.describe(error))))
            return nil
        }
    }

    // MARK: - Tunnel Settings

    private let discoveredMTU = Mutex<Int?>(nil)

    private func applyTunnelSettings() async throws {
        if let mtu = discoveredMTU.withLock({ $0 }) {
            try await setTunnelNetworkSettings(buildTunnelSettings(mtu: mtu))
            return
        }
        var mtu = TunnelConstants.fallbackMTU
        for candidate in TunnelConstants.tunnelMTUCandidates {
            guard (try? await setTunnelNetworkSettings(buildTunnelSettings(mtu: candidate))) != nil,
                  Self.interfaceMTU(forAddress: TunnelAddress.ipv4) == candidate else { continue }
            mtu = candidate
            break
        }
        if mtu == TunnelConstants.fallbackMTU {
            try await setTunnelNetworkSettings(buildTunnelSettings(mtu: mtu))
        }
        discoveredMTU.withLock { $0 = mtu }
    }

    private static func interfaceMTU(forAddress address: String) -> Int? {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return nil }
        defer { freeifaddrs(first) }
        var mtus: [String: Int] = [:]
        var owner: String?
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            let name = String(cString: entry.pointee.ifa_name)
            guard let socketAddress = entry.pointee.ifa_addr else { continue }
            switch Int32(socketAddress.pointee.sa_family) {
            case AF_LINK:
                if let data = entry.pointee.ifa_data?.assumingMemoryBound(to: if_data.self) {
                    mtus[name] = Int(data.pointee.ifi_mtu)
                }
            case AF_INET:
                var ipv4 = socketAddress.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &ipv4, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    if String(decoding: bytes, as: UTF8.self) == address {
                        owner = name
                    }
                }
            default:
                break
            }
        }
        guard let owner else { return nil }
        return mtus[owner]
    }

    private func buildTunnelSettings(mtu: Int) -> NEPacketTunnelNetworkSettings {
        let tunnelAddressIPv4 = TunnelAddress.ipv4
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelAddressIPv4)

        let hideVPNIcon = AWCore.getHideVPNIcon()
        let reflectionEnabled = AWCore.getReflectionEnabled()
        let includedRoutes = Self.parseRoutes(AWCore.getTunnelIncludedRoutes())
        let excludedRoutes = Self.parseRoutes(AWCore.getTunnelExcludedRoutes())

        let ipv4Settings = NEIPv4Settings(addresses: [tunnelAddressIPv4], subnetMasks: ["255.255.255.0"])
        var includedIPv4Routes = [NEIPv4Route.default()] + includedRoutes
        if reflectionEnabled {
            includedIPv4Routes.append(NEIPv4Route(destinationAddress: TunnelAddress.reflection, subnetMask: "255.255.255.255"))
        }
        if AWCore.getGatewayModeEnabled() {
            includedIPv4Routes.append(NEIPv4Route(destinationAddress: TunnelAddress.gatewayDNS, subnetMask: "255.255.255.255"))
        }
        ipv4Settings.includedRoutes = includedIPv4Routes
        var excludedIPv4Routes = excludedRoutes
        if hideVPNIcon {
            excludedIPv4Routes.append(NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "255.255.255.254"))
        }
        ipv4Settings.excludedRoutes = excludedIPv4Routes
        settings.ipv4Settings = ipv4Settings

        settings.dnsSettings = NEDNSSettings(servers: [tunnelAddressIPv4])
        settings.mtu = NSNumber(value: mtu)

        return settings
    }

    private static func parseRoutes(_ strings: [String]) -> [NEIPv4Route] {
        strings.compactMap(IPRoute.init).map { route in
            NEIPv4Route(destinationAddress: dottedQuad(route.network), subnetMask: dottedQuad(route.mask))
        }
    }

    private static func dottedQuad(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }

    private func reapplyTunnelSettings() async {
        do {
            try await applyTunnelSettings()
        } catch {
            guard !Task.isCancelled else { return }
            logger.report(.vpn, "Tunnel settings apply failed", error: error)
        }
    }

    open override func stopTunnel(with reason: NEProviderStopReason) async {
#if os(iOS)
        ControlCenter.shared.reloadControls(ofKind: "com.argsment.Anywhere.Widget.VPNToggle")
#endif

        let task: Task<Void, Never>? = providerState.withLock { state in
            state.transition(to: .stopping)
            defer { state.rootTask = nil }
            return state.rootTask
        }

        statsRecorder.stop()
        MITMScriptDiskStore.shared.flush()
        task?.cancel()

        logTunnelStop(reason: reason)

        await tunnelStack.stop()

        providerState.withLock { state in
            if state.phase == .stopping { state.transition(to: .stopped) }
        }
    }

    // MARK: - App Messages

    open override func handleAppMessage(_ messageData: Data) async -> Data? {
        let message: TunnelMessage
        do {
            message = try JSONDecoder().decode(TunnelMessage.self, from: messageData)
        } catch {
            logger.report(.ipc, "Message decode failed", error: error)
            return nil
        }

        switch message {
        case .testLatency(let configuration):
            let response = LatencyTestResponse(await LatencyTester.test(configuration))
            return encodeReply(response)

        case .fetchStats:
            return encodeReply(statsRecorder.snapshot())

        case .resetStats:
            tunnelStack.resetByteCounts()
            statsRecorder.reset()
            return encodeReply(statsRecorder.snapshot())

        case .fetchLogs:
            return encodeReply(LogsResponse(logs: tunnelStack.fetchLogs()))

        case .fetchRequests:
            return encodeReply(RequestsResponse(requests: tunnelStack.requestLog.snapshot()))

        case .fetchRemoteDevices:
            return encodeReply(RemoteDevicesResponse(devices: tunnelStack.remoteDevices.snapshot()))

        case .removeRemoteDevice(let address):
            tunnelStack.remoteDevices.remove(address)
            return encodeReply(RemoteDevicesResponse(devices: tunnelStack.remoteDevices.snapshot()))
        }
    }

    private func encodeReply(_ reply: some Encodable) -> Data? {
        do {
            return try JSONEncoder().encode(reply)
        } catch {
            logger.report(.ipc, "Reply encode failed", error: error)
            return nil
        }
    }

    private static func memoryFootprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size
        )
        let kr = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    open override func sleep() async {
        statsRecorder.noteSleep()
        MITMScriptDiskStore.shared.flush()
        await tunnelStack.sleep()
        TickScheduler.shared.suspend()
    }

    open override func wake() {
        statsRecorder.noteWake()
        TickScheduler.shared.resume()
    }

    // MARK: - Provider task tree

    private func run() async {
        await withDiscardingTaskGroup { group in
            group.addTask { [reapplySignal = tunnelStack.reapplySettingsSignal] in
                for await _ in reapplySignal {
                    await self.reapplyTunnelSettings()
                }
            }
            group.addTask {
                for await event in self.pathMonitorBridge.events() {
                    switch event {
                    case .path(let path):
                        guard path.status == .satisfied else { continue }
                        await self.resolveAndUpdateNetworkContext(path)
#if os(macOS)
                    case .wifiSSID(let ssid):
                        await self.tunnelStack.updateWiFiSSID(ssid)
#endif
                    }
                }
            }
            group.addTask {
                await self.monitorGatewayDetectionSetting()
            }
        }
    }

    // MARK: - Path Monitoring

    private func resolveAndUpdateNetworkContext(_ path: Network.NWPath) async {
        DNSResolver.proxies.flush()
        ECHResolver.shared.flush()
        tunnelStack.sourceClassifier.invalidate()

        let primaryType = path.availableInterfaces.first?.type
        let isWiFi = primaryType == .wifi
        let isCellular = primaryType == .cellular
        async let isBehindGateway = probeGateway(isCellular: isCellular)
#if os(iOS) || os(macOS)
        if isWiFi {
            let ssid = await pathMonitorBridge.currentWiFiSSID()
            await tunnelStack.updateNetworkContext(
                NetworkContext(
                    isWiFi: true, isCellular: false, ssid: ssid, isBehindGateway: await isBehindGateway
                )
            )
            return
        }
#endif
        await tunnelStack.updateNetworkContext(
            NetworkContext(
                isWiFi: isWiFi, isCellular: isCellular, ssid: nil, isBehindGateway: await isBehindGateway
            )
        )
    }

    // MARK: - Gateway Detection

    private func probeGateway(isCellular: Bool) async -> Bool {
        guard !isCellular, AWCore.getGatewayDetectionEnabled() else { return false }
        return await GatewayBeacon.probe()
    }

    private func monitorGatewayDetectionSetting() async {
        var wasEnabled = AWCore.getGatewayDetectionEnabled()
        for await _ in AWNotificationCenter.observe([.tunnelSettings]) {
            let isEnabled = AWCore.getGatewayDetectionEnabled()
            guard isEnabled != wasEnabled else { continue }
            wasEnabled = isEnabled
            let isBehindGateway = await probeGateway(isCellular: tunnelStack.networkContext.isCellular)
            await tunnelStack.updateGatewayPresence(isBehindGateway)
        }
    }

#if os(macOS)
    package func reportWiFiSSID(_ ssid: String?) {
        pathMonitorBridge.reportWiFiSSID(ssid)
    }
#endif

    private func logTunnelStop(reason: NEProviderStopReason) {
        let failure: String
        switch reason {
        case .providerFailed: failure = "provider failed"
        case .configurationFailed: failure = "configuration failed"
        case .connectionFailed: failure = "connection failed"
        case .internalError: failure = "internal error"
        default: return
        }
        logger.error(.vpn, "Tunnel stopped: \(failure)")
    }
}
