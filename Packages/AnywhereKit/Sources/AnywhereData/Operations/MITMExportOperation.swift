//
//  MITMExportOperation.swift
//  Anywhere
//
//  Created by NodePassProject on 10/9/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct MITMExportScheduler {
    package let debouncer: Debouncer
    package let ruleSetStore: MITMRuleSetStore
    package let moduleStore: ModuleStore

    package func schedule() {
        debouncer.schedule { [ruleSetStore, moduleStore] in
            let ruleSets = moduleStore.exportedMITMRuleSets + ruleSetStore.ruleSets
            await MITMExportOperation(ruleSets: ruleSets).run()
        }
    }
}

@MainActor
package struct MITMExportOperation {
    package let ruleSets: [MITMRuleSet]

    package func run() async {
        let ruleSets = ruleSets
        await Task.detached {
            if MITMSnapshot(ruleSets: ruleSets).exportBinaryToAppGroup() {
                AWNotificationCenter.post(.mitm)
            }
        }.value
    }
}
