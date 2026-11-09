//
//  ServiceCatalog.swift
//  Anywhere
//
//  Created by NodePassProject on 4/1/26.
//

import Foundation
import AnywhereCore

package nonisolated struct ServiceCatalog {
    package let supportedServices: [String]

    package func rules(for service: String) -> [RoutingRule] {
        RoutingRulesDatabase.shared.loadRules(for: service)
    }

    package static func load() -> ServiceCatalog {
        let services = RoutingRulesDatabase.shared.loadStringArray("supportedServices")
        return ServiceCatalog(supportedServices: services)
    }
}
