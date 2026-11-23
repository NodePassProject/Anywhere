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
    package var cellularProxyMode: ProxyMode?
    package var ssidProxyModes: [String: ProxyMode] = [:]
    package var gatewayDetectionEnabled = false
    package var blockUDP = false
    package var quicPolicy: QUICPolicy = .blocked
    package var blockWebRTC = true
    package var preventDNSLeak = false
    package var reflectionEnabled = false
    package var hideVPNIcon = false
    package var gatewayEnabled = false
    package var gatewayDeviceSettings: [GatewayDeviceSettings] = []
    package var gatewayMITMProfileServerEnabled = false
    package var tunnelIncludedRoutes: [String] = []
    package var tunnelExcludedRoutes: [String] = []
    package var syntheticAddressExcludedDomainSuffixes: [String] = []
    package var interceptExemptDNSServers: Set<String> = []

    package static func load() -> TunnelSettings {
        TunnelSettings(
            baseProxyMode: AWCore.getProxyMode(),
            cellularProxyMode: AWCore.getCellularProxyMode(),
            ssidProxyModes: Dictionary(AWCore.getSSIDProxyModes().map { ($0.ssid, $0.proxyMode) }, uniquingKeysWith: { first, _ in first }),
            gatewayDetectionEnabled: AWCore.getGatewayDetectionEnabled(),
            blockUDP: AWCore.getBlockUDP(),
            quicPolicy: AWCore.getQUICPolicy(),
            blockWebRTC: AWCore.getBlockWebRTC(),
            preventDNSLeak: AWCore.getPreventDNSLeak(),
            reflectionEnabled: AWCore.getReflectionEnabled(),
            hideVPNIcon: AWCore.getHideVPNIcon(),
            gatewayEnabled: AWCore.getGatewayModeEnabled(),
            gatewayDeviceSettings: AWCore.getGatewayDeviceSettings(),
            gatewayMITMProfileServerEnabled: AWCore.getGatewayMITMProfileServerEnabled(),
            tunnelIncludedRoutes: AWCore.getTunnelIncludedRoutes(),
            tunnelExcludedRoutes: AWCore.getTunnelExcludedRoutes(),
            syntheticAddressExcludedDomainSuffixes: AWCore.getSyntheticAddressExcludedDomainSuffixes(),
            interceptExemptDNSServers: TunnelStack.interceptExemptDNSServers()
        )
    }
}
