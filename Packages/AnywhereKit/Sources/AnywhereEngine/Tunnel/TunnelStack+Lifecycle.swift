//
//  TunnelStack+Lifecycle.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import Synchronization
@preconcurrency import NetworkExtension
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "TunnelStack+Lifecycle")

extension TunnelStack {

    // MARK: - Lifecycle

    package func start(packetFlow: NEPacketTunnelFlow, configuration: ProxyConfiguration) async -> Bool {
        guard transition(to: .starting) else { return false }
        let epoch = claimStartEpoch()
        TransportReclaim.unsealAll()
        asleep.store(false, ordering: .relaxed)
        makeFreshDutyCycleStreams()
        purgeOutputBuffer()
        AnywhereLogger.installLogSink { [weak self] event in
            self?.appendLog(event)
        }
        attachPacketFlow(packetFlow)
        self.configuration = configuration

        let udpPlane = UDPPlane(stack: self)
        self.udpPlane = udpPlane

        var precompiledRouting: DomainRouter.CompiledRouting?
        let startingSettings = TunnelSettings.load()
        let startingMode = Self.effectiveProxyMode(settings: startingSettings, network: networkContext)
        if let scope = Self.loadedRuleScope(settings: startingSettings, hostProxyMode: startingMode) {
            precompiledRouting = await domainRouter.compileRoutingConfiguration(scope: scope)
        }

        guard phase == .starting, epoch == startEpoch else {
            if epoch == startEpoch {
                attachPacketFlow(nil)
                self.configuration = nil
                self.udpPlane = nil
            }
            return false
        }
        configureRuntime(for: configuration, precompiledRouting: precompiledRouting)
        bringUpDataPlane(configuration: configuration)

        rootTask = Task { await self.run(packetFlow: packetFlow, udpPlane: udpPlane) }

        transition(to: .running)
        return true
    }

    // MARK: - Task tree

    private func run(packetFlow: NEPacketTunnelFlow, udpPlane: UDPPlane) async {
        await withDiscardingTaskGroup { group in
            group.addTask { [planeCommands] in
                for await command in planeCommands {
                    await udpPlane.apply(command)
                }
            }
            group.addTask {
                await self.runDutyCycle(packetFlow: packetFlow, udpPlane: udpPlane)
                await self.finishShutdown()
            }
        }
    }

    private func runDutyCycle(packetFlow: NEPacketTunnelFlow, udpPlane: UDPPlane) async {
        await withDiscardingTaskGroup { group in
            group.addTask { await self.runReadLoop(packetFlow: packetFlow, udpPlane: udpPlane) }
            group.addTask { await self.runOutputWriter() }
            group.addTask { await self.runSettingsObserver() }
            group.addTask { await self.runUDPCleanupLoop(udpPlane: udpPlane) }
            group.addTask { await self.runTCPIdleSweep() }
            for await job in self.nurseryJobs {
                switch job {
                case .deferredRestart(let configuration, let revalidateMode, let delay, let generation):
                    group.addTask {
                        await self.runDeferredRestart(
                            configuration: configuration,
                            revalidateMode: revalidateMode,
                            delay: delay,
                            generation: generation
                        )
                    }
                }
            }
            group.cancelAll()
        }
    }

    private func finishShutdown() {
        TransportReclaim.sealAll()
        tearDownDataPlane(tcp: .graceful)
        purgeOutputBuffer()
        attachPacketFlow(nil)
        OutboundConnector.setRoutingContext(nil)
        syntheticAddressPool.reset()
        connectionRouter.clearRejectMarks()
        ConnectionMetrics.shared.setDefaultServer(nil)
        configuration = nil
        finishPlaneCommands()
    }

    package func stop() async {
        switch phase {
        case .idle, .stopped:
            return
        case .stopping:
            await withCheckedContinuation { stopWaiters.append($0) }
            return
        case .starting, .running:
            break
        }
        transition(to: .stopping)
        nurseryJobContinuation.finish()
        await rootTask?.value
        rootTask = nil
        AnywhereLogger.installLogSink(nil)
        transition(to: .stopped)
        let waiters = stopWaiters
        stopWaiters = []
        for waiter in waiters { waiter.resume() }
    }
    
    package func applyConfiguration(_ newConfiguration: ProxyConfiguration) {
        guard phase == .running, newConfiguration != configuration else { return }
        restartStack(configuration: newConfiguration)
    }

    package func sleep() {
        guard phase == .running, let configuration else { return }
        asleep.store(true, ordering: .relaxed)
        tearDownDataPlane(tcp: .silent)
        bringUpDataPlane(configuration: configuration)
    }

    package nonisolated func wake() {
        asleep.store(false, ordering: .relaxed)
    }

    package func updateNetworkContext(_ context: NetworkContext) {
        guard context != networkContext else { return }
        if context.isBehindGateway != networkContext.isBehindGateway {
            logger.info(.gateway, context.isBehindGateway ? "Anywhere gateway detected" : "Anywhere gateway no longer detected")
        }
        networkContext = context

        guard phase == .running, let configuration else { return }
        let newEffective = computeEffectiveProxyMode()
        guard newEffective != proxyMode else { return }
        restartStack(configuration: configuration, revalidateMode: true)
    }

    package func updateGatewayPresence(_ isBehindGateway: Bool) {
        var context = networkContext
        context.isBehindGateway = isBehindGateway
        updateNetworkContext(context)
    }

#if os(macOS)
    package func updateWiFiSSID(_ ssid: String?) {
        guard networkContext.isWiFi else { return }
        var context = networkContext
        context.ssid = ssid
        updateNetworkContext(context)
    }
#endif

    // MARK: - Data plane

    private enum TCPTeardown {
        case graceful
        case silent
    }
    
    private func bringUpDataPlane(configuration: ProxyConfiguration) {
        guard !dataPlaneUp else {
            logger.error(.tunnelStack, "Data plane already up")
            return
        }
        dataPlaneUp = true
        let ipStack = makeIPStack()
        self.ipStack = ipStack
        liveIPStack.withLock { $0 = ipStack }
        startIPStackTick()
        submitPlaneCommand(.setMultiplexerPool(configuration.makeUDPMultiplexerPool()))
    }
    
    private func tearDownDataPlane(tcp: TCPTeardown) {
        guard dataPlaneUp else { return }
        dataPlaneUp = false
        liveIPStack.withLock { $0 = nil }

        ipStackTick?.cancel()
        ipStackTick = nil

        ipStackAbortContext.store(.teardown, ordering: .relaxed)
        switch tcp {
        case .graceful:
            purgeOutputBuffer()
            closeAllActiveTCP()
            dataPlaneGeneration.wrappingAdd(1, ordering: .acquiringAndReleasing)
        case .silent:
            dataPlaneGeneration.wrappingAdd(1, ordering: .acquiringAndReleasing)
            purgeOutputBuffer()
            discardAllActiveTCP()
        }

        reclaimAllOutboundPools()
        submitPlaneCommand(.reclaim)

        ipStack?.shutdown()
        ipStack = nil
        tcpConnections.withLock { $0.removeAll() }
        ipStackAbortContext.store(.none, ordering: .relaxed)
    }

    private func closeAllActiveTCP() {
        for connection in ipStack?.connections() ?? [] { connection.close() }
    }

    private func discardAllActiveTCP() {
        for connection in ipStack?.connections() ?? [] { connection.discard() }
    }

    private func reclaimAllOutboundPools() {
        TransportReclaim.reclaimAll()
        MITMScriptHTTP2Pool.shared.reclaim()
    }

    // MARK: - Restart

    private func restartStack(configuration: ProxyConfiguration, revalidateMode: Bool = false) {
        if revalidateMode, deferredRestartScheduled { return }

        let now = MonotonicClock.now
        let elapsed = now - lastRestartTime

        if elapsed < TunnelConstants.restartThrottleInterval {
            let delay = TunnelConstants.restartThrottleInterval - elapsed
            deferredRestartGeneration += 1
            deferredRestartScheduled = true
            nurseryJobContinuation.yield(.deferredRestart(
                configuration: configuration, revalidateMode: revalidateMode,
                delay: delay, generation: deferredRestartGeneration
            ))
            return
        }

        restartStackNow(configuration: configuration)
    }

    private func runDeferredRestart(
        configuration: ProxyConfiguration,
        revalidateMode: Bool,
        delay: TimeInterval,
        generation: Int
    ) async {
        try? await Task.sleep(seconds: delay, precision: .relaxed)
        guard generation == deferredRestartGeneration else { return }
        deferredRestartScheduled = false
        guard !Task.isCancelled, phase == .running else { return }
        if revalidateMode, computeEffectiveProxyMode() == proxyMode { return }
        restartStackNow(configuration: configuration)
    }

    private func restartStackNow(configuration: ProxyConfiguration) {
        guard phase == .running else { return }
        deferredRestartGeneration += 1
        deferredRestartScheduled = false
        lastRestartTime = MonotonicClock.now

        tearDownDataPlane(tcp: .graceful)

        connectionRouter.clearRejectMarks()

        self.configuration = configuration
        configureRuntime(for: configuration)
        bringUpDataPlane(configuration: configuration)
    }

    // MARK: - Settings Observation

    private func runSettingsObserver() async {
        for await change in AWNotificationCenter.observe([.activeConfiguration, .tunnelSettings, .routing, .mitm]) {
            switch change {
            case .activeConfiguration: handleActiveConfigurationChanged()
            case .tunnelSettings: handleSettingsChanged()
            case .routing: await handleRoutingChanged()
            case .mitm: handleMITMChanged()
            case .certificatePolicy: break
            }
        }
    }

    private func handleActiveConfigurationChanged() {
        guard phase == .running else { return }
        let active: ProxyConfiguration?
        do {
            active = try ActiveConfiguration.load()
        } catch {
            logger.report(.store, error: AnywhereError.store(.corrupted(.configurations, detail: AnywhereError.describe(error))))
            return
        }
        guard let active else { return }
        applyConfiguration(active)
    }

    private func handleSettingsChanged() {
        DNSHosts.shared.invalidate()
        guard phase == .running, let configuration else { return }

        let old = settings
        let new = TunnelSettings.load()
        guard new != old else { return }
        settings = new
        
        publishUDPConfig()

        if new.quicPolicy != old.quicPolicy {
            submitPlaneCommand(.revalidateQUIC)
        }
        if new.preventDNSLeak != old.preventDNSLeak {
            publishOutboundRoutingContext(configuration: configuration)
        }
        if new.reflectionEnabled != old.reflectionEnabled {
            publishReflectionEnabled()
        }
        if new.gatewayEnabled != old.gatewayEnabled
            || new.gatewayMITMProfileServerEnabled != old.gatewayMITMProfileServerEnabled {
            publishGatewayEnabled()
        }
        let tunnelRoutesChanged = new.tunnelIncludedRoutes != old.tunnelIncludedRoutes
            || new.tunnelExcludedRoutes != old.tunnelExcludedRoutes
            || new.hideVPNIcon != old.hideVPNIcon
            || new.reflectionEnabled != old.reflectionEnabled
            || new.gatewayEnabled != old.gatewayEnabled
        if tunnelRoutesChanged {
            requestReapplyTunnelSettings()
        }

        let gatewayDevicesChanged = (new.gatewayEnabled ? new.gatewayDeviceSettings : [])
            != (old.gatewayEnabled ? old.gatewayDeviceSettings : [])
        if computeEffectiveProxyMode() != proxyMode || gatewayDevicesChanged {
            restartStack(configuration: configuration)
        }
    }

    private func handleRoutingChanged() async {
        guard phase == .running else { return }
        guard let scope = loadedRuleScope else { return }
        let compiled = await domainRouter.compileRoutingConfiguration(scope: scope)
        guard phase == .running, loadedRuleScope == scope else { return }
        domainRouter.install(compiled)
        connectionRouter.clearRejectMarks()
    }

    private func handleMITMChanged() {
        guard phase == .running else { return }
        loadMITMSetting()
        publishUDPConfig()
        submitPlaneCommand(.revalidateQUIC)
    }
}
