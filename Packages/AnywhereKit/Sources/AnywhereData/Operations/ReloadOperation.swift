//
//  ReloadOperation.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package protocol Reloadable {
    func reload() async
}

extension ConfigurationStore: Reloadable {}
extension ChainStore: Reloadable {}
extension GroupStore: Reloadable {}
extension SubscriptionStore: Reloadable {}
extension RoutingRuleSetStore: Reloadable {}
extension MITMRuleSetStore: Reloadable {}
extension ModuleStore: Reloadable {}

@MainActor
package struct ReloadOperation {
    package let stores: [any Reloadable]
    package let reaction: StoreMutationReaction

    package func run() async {
        for store in stores {
            await store.reload()
        }
        reaction.run()
    }
}
