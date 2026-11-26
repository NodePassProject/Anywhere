//
//  ProxyMode.swift
//  Anywhere
//
//  Created by NodePassProject on 5/23/26.
//

import Foundation

package nonisolated enum ProxyMode: String, CaseIterable {
    case strictGlobal
    case global
    case routed
    case direct
    case strictDirect

    package var title: String {
        switch self {
        case .strictGlobal: return String(localized: "Strict Global", bundle: .module)
        case .global: return String(localized: "Global", bundle: .module)
        case .routed: return String(localized: "Routed", bundle: .module)
        case .direct: return String(localized: "Direct", bundle: .module)
        case .strictDirect: return String(localized: "Strict Direct", bundle: .module)
        }
    }

    package var symbol: String {
        switch self {
        case .strictGlobal: "chevron.right.2"
        case .global: "chevron.right"
        case .routed: "arrow.trianglehead.branch"
        case .direct: "chevron.up"
        case .strictDirect: "chevron.up.2"
        }
    }

    package var summary: String? {
        switch self {
        case .strictGlobal: return String(localized: "Sends everything through the proxy as is.", bundle: .module)
        case .global: return String(localized: "Sends everything through the proxy. Settings other than routing rules still apply.", bundle: .module)
        case .routed: return nil
        case .direct: return String(localized: "Sends everything directly. Settings other than routing rules still apply.", bundle: .module)
        case .strictDirect: return String(localized: "Sends everything directly as is.", bundle: .module)
        }
    }

    package var followsRoutingRules: Bool {
        self == .routed
    }

    package var appliesMITMAndPurify: Bool {
        switch self {
        case .global, .routed, .direct: true
        case .strictGlobal, .strictDirect: false
        }
    }

    package var sendsDirectly: Bool {
        switch self {
        case .direct, .strictDirect: true
        case .strictGlobal, .global, .routed: false
        }
    }

    package var enforcedPreventDNSLeak: Bool? {
        switch self {
        case .strictGlobal, .global: true
        case .direct: false
        case .routed, .strictDirect: nil
        }
    }
}
