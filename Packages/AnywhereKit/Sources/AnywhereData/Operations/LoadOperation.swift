//
//  LoadOperation.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct LoadOperation {
    package let configurationStore: ConfigurationStore
    package let reaction: StoreMutationReaction

    package func run() async {
        await configurationStore.loadInitial()
        reaction.run()
    }
}
