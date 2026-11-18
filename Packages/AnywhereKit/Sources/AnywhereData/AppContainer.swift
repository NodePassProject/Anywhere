//
//  AppContainer.swift
//  Anywhere
//
//  Created by NodePassProject on 8/3/26.
//

import Foundation
import NetworkExtension
import Observation
import AnywhereCore

@MainActor
package final class AppContainer {
    package let syncStore: SyncStore

    // MARK: - Residents

    package let tunnel: TunnelController
    package let selection = ProxySelection()
    package let latency = LatencyCenter()
    package let stats = ConnectionStats()
    package let appState = AppState()

    package let configurationStore: ConfigurationStore
    package let chainStore: ChainStore
    package let groupStore: GroupStore
    package let subscriptionStore: SubscriptionStore
    package let routingRuleSetStore: RoutingRuleSetStore
    package let mitmRuleSetStore: MITMRuleSetStore
    package let moduleStore: ModuleStore
    package let certificateStore: CertificateStore

    private let routingExportDebouncer = Debouncer(interval: .seconds(2))
    private let mitmExportDebouncer = Debouncer(interval: .milliseconds(500))
    private var started = false

    package init(syncStore: SyncStore = .shared, tunnelProvider: TunnelProviding? = nil) {
        self.syncStore = syncStore

        tunnel = TunnelController(provider: tunnelProvider ?? LiveTunnelProvider())
        configurationStore = ConfigurationStore(syncStore: syncStore)
        chainStore = ChainStore(syncStore: syncStore)
        groupStore = GroupStore(syncStore: syncStore)
        subscriptionStore = SubscriptionStore(syncStore: syncStore)
        routingRuleSetStore = RoutingRuleSetStore(syncStore: syncStore)
        mitmRuleSetStore = MITMRuleSetStore(syncStore: syncStore)
        moduleStore = ModuleStore(syncStore: syncStore)
        certificateStore = CertificateStore()
    }

    // MARK: - Operation Factories

    package var routingExportScheduler: RoutingExportScheduler {
        RoutingExportScheduler(
            debouncer: routingExportDebouncer,
            ruleSetStore: routingRuleSetStore,
            moduleStore: moduleStore,
            configurationStore: configurationStore,
            chainStore: chainStore
        )
    }

    package var mitmExportScheduler: MITMExportScheduler {
        MITMExportScheduler(
            debouncer: mitmExportDebouncer,
            ruleSetStore: mitmRuleSetStore,
            moduleStore: moduleStore
        )
    }

    package var mutationReaction: StoreMutationReaction {
        StoreMutationReaction(
            configurationStore: configurationStore,
            subscriptionStore: subscriptionStore,
            chainStore: chainStore,
            routingRuleSetStore: routingRuleSetStore,
            moduleStore: moduleStore,
            selection: selection,
            latency: latency,
            appState: appState,
            routingExportScheduler: routingExportScheduler,
            mitmExportScheduler: mitmExportScheduler
        )
    }

    // MARK: - Startup

    package func start() {
        guard !started else { return }
        started = true

        Task { await LoadOperation(configurationStore: configurationStore, reaction: mutationReaction).run() }
        observeTunnelStatus()
        observeSelection()
        routingExportScheduler.schedule()
        mitmExportScheduler.schedule()
        tunnel.start()
    }
    
    private func observeTunnelStatus() {
        withObservationTracking {
            _ = tunnel.rawStatus
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                TunnelSessionReaction(tunnel: self.tunnel, stats: self.stats, selection: self.selection).run()
                self.observeTunnelStatus()
            }
        }
    }
    
    private func observeSelection() {
        withObservationTracking {
            _ = selection.selectedConfiguration
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.observeSelection()
                await self.tunnel.publish(self.selection.selectedConfiguration)
            }
        }
    }
}
