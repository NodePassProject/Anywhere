//
//  OrphanedConfigurationCleanup.swift
//  Anywhere
//
//  Created by NodePassProject on 11/16/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct OrphanedConfigurationCleanup {
    package enum UnknownSubscriptionPolicy {
        case keep
        case removeStale
        case remove
    }

    package let configurationStore: ConfigurationStore
    package let subscriptionStore: SubscriptionStore

    package func run(unknownSubscriptions: UnknownSubscriptionPolicy, now: Date = .now) {
        let liveIds = Set(subscriptionStore.subscriptions.map(\.id))
        let subscriptionDeletionDates = subscriptionStore.deletionDates
        let canJudgeUnknown = !subscriptionStore.hasUnreadableItems
        let staleBefore = now.addingTimeInterval(-Tombstone.lifetime)

        var deletionDates: [UUID: Date] = [:]
        for configuration in configurationStore.configurations {
            guard let subscriptionId = configuration.subscriptionId, !liveIds.contains(subscriptionId) else { continue }
            if let deletedAt = subscriptionDeletionDates[subscriptionId] {
                if configuration.updatedAt <= deletedAt {
                    deletionDates[configuration.id] = deletedAt
                }
                continue
            }
            guard canJudgeUnknown else { continue }
            switch unknownSubscriptions {
            case .keep:
                break
            case .removeStale:
                if configuration.updatedAt < staleBefore {
                    deletionDates[configuration.id] = now
                }
            case .remove:
                deletionDates[configuration.id] = now
            }
        }
        configurationStore.deleteConfigurations(deletedAt: deletionDates)
    }
}
