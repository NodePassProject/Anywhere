//
//  SourcePolicy.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation
import AnywhereIP
import AnywhereCore

package nonisolated struct SourcePolicy: Equatable, Sendable {
    package let proxyMode: ProxyMode
    package let defaultRouteTarget: RouteTarget
    package let blockUDP: Bool
    package let quicPolicy: QUICPolicy
    package let blockWebRTC: Bool
    package let mitmEnabled: Bool
    package let preventDNSLeak: Bool

    package var ruleScope: DomainRouter.Scope? {
        Self.ruleScope(for: proxyMode)
    }

    package static func ruleScope(for proxyMode: ProxyMode) -> DomainRouter.Scope? {
        switch proxyMode {
        case .routed: .allRules
        case .global, .direct: .adBlockOnly
        case .strictGlobal, .strictDirect: nil
        }
    }

    package static func widestRuleScope(of proxyModes: some Sequence<ProxyMode>) -> DomainRouter.Scope? {
        var widest: DomainRouter.Scope?
        for proxyMode in proxyModes {
            switch ruleScope(for: proxyMode) {
            case .allRules: return .allRules
            case .adBlockOnly: widest = .adBlockOnly
            case nil: break
            }
        }
        return widest
    }

    package static func ipv4Address(_ string: String) -> IPAddress? {
        var raw = in_addr()
        guard inet_pton(AF_INET, string, &raw) == 1 else { return nil }
        return .v4(IPAddress.V4(rawValue: UInt32(bigEndian: raw.s_addr)))
    }
}
