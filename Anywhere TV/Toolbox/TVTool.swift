//
//  TVTool.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

nonisolated enum TVTool: Hashable, CaseIterable {
    case data
    case tunnel
    case purify
    case routing
    case trustedCertificates

    var name: String {
        switch self {
        case .data: String(localized: "Data")
        case .tunnel: String(localized: "Tunnel")
        case .purify: String(localized: "Purify")
        case .routing: String(localized: "Routing")
        case .trustedCertificates: String(localized: "Trusted Certificates")
        }
    }

    var summary: String {
        switch self {
        case .data: String(localized: "Manage your Anywhere data")
        case .tunnel: String(localized: "Configure how the tunnel operates")
        case .purify: String(localized: "Block unwanted traffic")
        case .routing: String(localized: "Control how your traffic is routed")
        case .trustedCertificates: String(localized: "Manage the certificates you trust")
        }
    }

    var symbol: String {
        switch self {
        case .data: "cylinder.split.1x2.fill"
        case .tunnel: "hammer.fill"
        case .purify: "drop.fill"
        case .routing: "arrow.triangle.branch"
        case .trustedCertificates: "checkmark.seal.fill"
        }
    }
}

struct TVToolStatus {
    enum Kind {
        case on
        case off
        case warning
        case neutral
    }

    let text: String
    let kind: Kind

    init(_ text: String, _ kind: Kind) {
        self.text = text
        self.kind = kind
    }

    var color: UIColor {
        switch kind {
        case .on: .systemGreen
        case .off: .systemGray
        case .warning: .systemRed
        case .neutral: .systemBlue
        }
    }
}
