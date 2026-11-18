//
//  StoreMutationReaction.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct StoreMutationReaction {
    package let configurationStore: ConfigurationStore
    package let subscriptionStore: SubscriptionStore
    package let chainStore: ChainStore
    package let routingRuleSetStore: RoutingRuleSetStore
    package let moduleStore: ModuleStore
    package let selection: ProxySelection
    package let latency: LatencyCenter
    package let appState: AppState
    package let routingExportScheduler: RoutingExportScheduler
    package let mitmExportScheduler: MITMExportScheduler

    package func run(cloudFetchCompleted: Bool = false) {
        let unknownSubscriptions: OrphanedConfigurationCleanup.UnknownSubscriptionPolicy =
            if !AWCore.getICloudSyncEnabled() {
                .remove
            } else if cloudFetchCompleted {
                .removeStale
            } else {
                .keep
            }
        OrphanedConfigurationCleanup(configurationStore: configurationStore, subscriptionStore: subscriptionStore)
            .run(unknownSubscriptions: unknownSubscriptions)

        let configurations = configurationStore.configurations
        let chains = chainStore.chains

        selection.revalidate(configurations: configurations, chains: chains)

        latency.pruneLatencyState(liveConfigurationIds: Set(configurations.map(\.id)))
        latency.pruneChainLatencyState(liveChainIds: Set(chains.map(\.id)))

        let availableIds = Set(configurations.map { $0.id.uuidString })
            .union(chains.map { $0.id.uuidString })
        var affected = routingRuleSetStore.clearOrphanedAssignments(availableIds: availableIds)
        affected += moduleStore.clearOrphanedAssignments(availableIds: availableIds)
        if !affected.isEmpty { appState.orphanedRuleSetNames = affected }

        routingExportScheduler.schedule()
        mitmExportScheduler.schedule()
    }
}
