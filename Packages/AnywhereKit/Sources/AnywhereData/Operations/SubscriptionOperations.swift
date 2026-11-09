//
//  SubscriptionOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct SubscriptionOperations {
    package let store: SubscriptionStore
    package let configurationStore: ConfigurationStore
    package let reaction: StoreMutationReaction

    package func add(_ subscription: Subscription, result: SubscriptionFetcher.Result) {
        store.add(subscription)
        let stableIDs = AJSONParser.stableIDs(for: result.stableKeys, in: subscription.id)
        let tagged = result.configurations.map { configuration in
            ProxyConfiguration(
                id: stableIDs[configuration.id] ?? configuration.id, name: configuration.name,
                serverAddress: configuration.serverAddress, serverPort: configuration.serverPort,
                subscriptionId: subscription.id,
                outbound: configuration.outbound
            )
        }
        configurationStore.replaceConfigurations(for: subscription.id, with: tagged)
        reaction.run()
    }
    
    package func delete(_ subscription: Subscription) {
        configurationStore.deleteConfigurations(for: subscription.id)
        store.delete(subscription)
        reaction.run()
    }

    package func rename(_ subscription: Subscription, to newName: String) {
        store.rename(subscription, to: newName)
    }

    package func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        store.move(fromOffsets: source, toOffset: destination)
    }
    
    package func refresh(_ subscription: Subscription) async throws {
        let subscriptionId = subscription.id
        let url = store.subscriptions.first { $0.id == subscriptionId }?.url ?? subscription.url
        let result = try await SubscriptionFetcher.fetch(url: url)

        guard let current = store.subscriptions.first(where: { $0.id == subscriptionId }) else { return }

        let stableIDs = AJSONParser.stableIDs(for: result.stableKeys, in: subscriptionId)
        let claimedIDs = Set(stableIDs.values)

        let oldConfigurations = configurationStore.configurations(for: current)
        var oldByName: [String: [ProxyConfiguration]] = [:]
        for old in oldConfigurations where !claimedIDs.contains(old.id) {
            oldByName[old.name, default: []].append(old)
        }
        var oldNameCursor: [String: Int] = [:]

        var newConfigurations: [ProxyConfiguration] = []
        for configuration in result.configurations {
            let name = configuration.name
            let cursor = oldNameCursor[name, default: 0]
            let id: UUID
            if let stableID = stableIDs[configuration.id] {
                id = stableID
            } else if let group = oldByName[name], cursor < group.count {
                id = group[cursor].id
                oldNameCursor[name] = cursor + 1
            } else {
                id = configuration.id
            }
            newConfigurations.append(ProxyConfiguration(
                id: id, name: configuration.name,
                serverAddress: configuration.serverAddress, serverPort: configuration.serverPort,
                subscriptionId: subscriptionId,
                outbound: configuration.outbound
            ))
        }

        configurationStore.replaceConfigurations(for: subscriptionId, with: newConfigurations)
        store.applyRefreshResult(result, to: subscriptionId)
        reaction.run()
    }
}
