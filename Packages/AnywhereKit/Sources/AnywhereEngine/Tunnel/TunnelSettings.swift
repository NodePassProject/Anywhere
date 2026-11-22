//
//  TunnelSettings.swift
//  Anywhere
//
//  Created by NodePassProject on 7/12/26.
//

import Foundation
import AnywhereCore

package nonisolated struct TunnelSettings: Equatable {
    package var baseProxyMode: ProxyMode = .routed
    package var trustedNetworkProxyMode: ProxyMode = .direct
    package var trustedSSIDs: Set<String> = []
    package var alwaysTrustCellular = false
    package var alwaysUntrustCellular = false
    package var blockUDP = false
    package var quicPolicy: QUICPolicy = .blocked
    package var blockWebRTC = true
    package var preventDNSLeak = false
    package var reflectionEnabled = false
    package var hideVPNIcon = false
    package var gatewayEnabled = false
    package var tunnelIncludedRoutes: [String] = []
    package var tunnelExcludedRoutes: [String] = []
    package var syntheticAddressExcludedDomainSuffixes: [String] = []
    package var interceptExemptDNSServers: Set<String> = []

    package static func load() -> TunnelSettings {
        TunnelSettings(
            baseProxyMode: AWCore.getProxyMode(),
            trustedNetworkProxyMode: AWCore.getTrustedNetworkProxyMode(),
            trustedSSIDs: Set(AWCore.getTrustedSSIDs()),
            alwaysTrustCellular: AWCore.getAlwaysTrustCellular(),
            alwaysUntrustCellular: AWCore.getAlwaysUntrustCellular(),
            blockUDP: AWCore.getBlockUDP(),
            quicPolicy: AWCore.getQUICPolicy(),
            blockWebRTC: AWCore.getBlockWebRTC(),
            preventDNSLeak: AWCore.getPreventDNSLeak(),
            reflectionEnabled: AWCore.getReflectionEnabled(),
            hideVPNIcon: AWCore.getHideVPNIcon(),
            gatewayEnabled: AWCore.getGatewayModeEnabled(),
            tunnelIncludedRoutes: AWCore.getTunnelIncludedRoutes(),
            tunnelExcludedRoutes: AWCore.getTunnelExcludedRoutes(),
            syntheticAddressExcludedDomainSuffixes: AWCore.getSyntheticAddressExcludedDomainSuffixes(),
            interceptExemptDNSServers: TunnelStack.interceptExemptDNSServers()
        )
    }
}
