//
//  ConfigurationOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct ConfigurationOperations {
    package let store: ConfigurationStore
    package let reaction: StoreMutationReaction

    package func add(_ configuration: ProxyConfiguration) {
        store.add(configuration)
        reaction.run()
    }

    package func update(_ configuration: ProxyConfiguration) {
        store.update(configuration)
        reaction.run()
    }

    package func importStandalone(_ document: AJSONParser.ParseResult) -> [ProxyConfiguration] {
        let stableIDs = AJSONParser.stableIDs(for: document.stableKeys, in: AJSONParser.fileNamespace)
        let imported = document.configurations.map { configuration in
            ProxyConfiguration(
                id: stableIDs[configuration.id] ?? configuration.id, name: configuration.name,
                serverAddress: configuration.serverAddress, serverPort: configuration.serverPort,
                outbound: configuration.outbound
            )
        }
        store.upsert(imported)
        reaction.run()
        return imported
    }

    package func delete(_ configuration: ProxyConfiguration) {
        store.delete(configuration)
        reaction.run()
    }

    package func move(withIds ids: [UUID], fromOffsets source: IndexSet, toOffset destination: Int) {
        store.moveConfigurations(withIds: ids, fromOffsets: source, toOffset: destination)
        reaction.run()
    }

    package func reorder(for subscriptionId: UUID, to orderedIds: [UUID]) {
        store.reorderConfigurations(for: subscriptionId, to: orderedIds)
        reaction.run()
    }
}
