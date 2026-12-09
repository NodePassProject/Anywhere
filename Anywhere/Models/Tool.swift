//
//  Tool.swift
//  Anywhere
//
//  Created by NodePassProject on 12/9/26.
//

import SwiftUI

enum Tool: String, CaseIterable, Identifiable {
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

    var id: Self { self }

    var name: String {
        switch self {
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
        case .energy: "bolt.fill"
        case .data: "cylinder.split.1x2.fill"
        case .personalization: "paintpalette.fill"
        case .tunnel: "hammer.fill"
        case .purify: "drop.fill"
        case .routing: "arrow.triangle.branch"
        case .mitm: "key.horizontal.fill"
        case .modules: "shippingbox.fill"
        case .trustedCertificates: "checkmark.seal.fill"
        case .scenarioMode: "network"
        case .diagnosis: "stethoscope"
        case .about: "info.circle.fill"
        }
    }

    var tint: Color {
        switch self {
        case .energy: .green
        case .data: .gray
        case .personalization: .pink
        case .tunnel: .gray
        case .purify: .blue
        case .routing: .purple
        case .mitm: .teal
        case .modules: .orange
        case .trustedCertificates: .green
        case .scenarioMode: .blue
        case .diagnosis: .blue
        case .about: .gray
        }
    }
}

enum ToolSection: CaseIterable, Identifiable {
    case app
    case vpn
    case security
    case more

    var id: Self { self }

    var title: String {
        switch self {
        case .app: String(localized: "App")
        case .vpn: String(localized: "VPN")
        case .security: String(localized: "Security")
        case .more: String(localized: "More")
        }
    }

    var tools: [Tool] {
        switch self {
        case .app: [.energy, .data, .personalization]
        case .vpn: [.tunnel, .purify, .routing, .mitm, .modules]
        case .security: [.trustedCertificates, .scenarioMode]
        case .more: [.diagnosis, .about]
        }
    }
}
