//
//  Page.swift
//  Anywhere
//
//  Created by NodePassProject on 9/23/26.
//

import Foundation
import AnywhereCore
import AnywhereData

enum Page: Equatable, Hashable, Identifiable, CaseIterable {
    case launchpad
    case dashboard
    case toolbox
    case energy
    case data
    case personalization
    case tunnel
    case purify
    case routing
    case mitm
    case modules
    case trustedCertificates
    case scenarioMode
    case diagnosis
    case about
    
    var id: Int {
        switch self {
        case .launchpad: 0
        case .dashboard: 1
        case .toolbox: 2
        case .energy: 3
        case .data: 4
        case .personalization: 5
        case .tunnel: 6
        case .purify: 7
        case .routing: 8
        case .mitm: 9
        case .modules: 10
        case .trustedCertificates: 11
        case .scenarioMode: 12
        case .diagnosis: 13
        case .about: 14
        }
    }
    
    var name: String {
        switch self {
        case .launchpad: String(localized: "Launchpad")
        case .dashboard: String(localized: "Dashboard")
        case .toolbox: String(localized: "Toolbox")
        case .energy: String(localized: "Energy")
        case .data: String(localized: "Data")
        case .personalization: String(localized: "Personalization")
        case .tunnel: String(localized: "Tunnel")
        case .purify: String(localized: "Purify")
        case .routing: String(localized: "Routing")
        case .mitm: String(localized: "MITM")
        case .modules: String(localized: "Modules")
        case .trustedCertificates: String(localized: "Trusted Certificates")
        case .scenarioMode: String(localized: "Scenario Mode")
        case .diagnosis: String(localized: "Diagnosis")
        case .about: String(localized: "About")
        }
    }
    
    var symbol: String {
        switch self {
        case .launchpad: "anywhere"
        case .dashboard: "rectangle.3.group"
        case .toolbox: "latch.2.case"
        case .energy: "bolt"
        case .data: "cylinder.split.1x2"
        case .personalization: "paintpalette"
        case .tunnel: "hammer"
        case .purify: "drop"
        case .routing: "arrow.triangle.branch"
        case .mitm: "key.horizontal"
        case .modules: "shippingbox"
        case .trustedCertificates: "checkmark.seal"
        case .scenarioMode: "network"
        case .diagnosis: "stethoscope"
        case .about: "info.circle"
        }
    }
}
