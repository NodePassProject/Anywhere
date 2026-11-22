//
//  AppSettings.swift
//  Anywhere
//
//  Created by NodePassProject on 6/9/26.
//

import Foundation
import Observation
import AnywhereCore
import AnywhereData

@MainActor
@Observable
final class AppSettings {
    @ObservationIgnored var onTunnelBehaviorChange: (() -> Void)?

    // MARK: - Persist only

    var experimentalEnabled: Bool {
        didSet { AWCore.setExperimentalEnabled(experimentalEnabled) }
    }

    var iCloudSyncEnabled: Bool {
        didSet {
            AWCore.setICloudSyncEnabled(iCloudSyncEnabled)
            Task { await CloudSync.shared.syncEnabledDidChange() }
        }
    }

    var showVoyagerCard: Bool {
        didSet { AWCore.setShowVoyagerCard(showVoyagerCard) }
    }

    var homeBackgroundLightStartData: Data? {
        didSet { AWCore.setThemeColorData(.homeBackgroundLightStart, homeBackgroundLightStartData) }
    }

    var homeBackgroundLightEndData: Data? {
        didSet { AWCore.setThemeColorData(.homeBackgroundLightEnd, homeBackgroundLightEndData) }
    }

    var homeBackgroundDarkStartData: Data? {
        didSet { AWCore.setThemeColorData(.homeBackgroundDarkStart, homeBackgroundDarkStartData) }
    }

    var homeBackgroundDarkEndData: Data? {
        didSet { AWCore.setThemeColorData(.homeBackgroundDarkEnd, homeBackgroundDarkEndData) }
    }

    var statCardBackgroundLightData: Data? {
        didSet { AWCore.setThemeColorData(.statCardBackgroundLight, statCardBackgroundLightData) }
    }

    var statCardBackgroundDarkData: Data? {
        didSet { AWCore.setThemeColorData(.statCardBackgroundDark, statCardBackgroundDarkData) }
    }
    
    var subscriptionDNSMode: DNSMode {
        didSet {
            AWCore.setSubscriptionDNSMode(subscriptionDNSMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var subscriptionDNSUDPServer: String {
        didSet {
            AWCore.setSubscriptionDNSUDPServer(subscriptionDNSUDPServer)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var subscriptionDNSDoHURL: String {
        didSet {
            AWCore.setSubscriptionDNSDoHURL(subscriptionDNSDoHURL)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var remnawaveHWIDEnabled: Bool {
        didSet { AWCore.setRemnawaveHWIDEnabled(remnawaveHWIDEnabled) }
    }

    // MARK: - Persist + notify the tunnel
    
    var proxyMode: ProxyMode {
        didSet {
            AWCore.setProxyMode(proxyMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var trustedNetworkProxyMode: ProxyMode {
        didSet {
            AWCore.setTrustedNetworkProxyMode(trustedNetworkProxyMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var tunnelExcludedRoutes: [String] {
        didSet {
            AWCore.setTunnelExcludedRoutes(tunnelExcludedRoutes)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var tunnelIncludedRoutes: [String] {
        didSet {
            AWCore.setTunnelIncludedRoutes(tunnelIncludedRoutes)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var syntheticAddressExcludedDomainSuffixes: [String] {
        didSet {
            AWCore.setSyntheticAddressExcludedDomainSuffixes(syntheticAddressExcludedDomainSuffixes)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var blockUDP: Bool {
        didSet {
            AWCore.setBlockUDP(blockUDP)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var quicPolicy: QUICPolicy {
        didSet {
            AWCore.setQUICPolicy(quicPolicy)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var blockWebRTC: Bool {
        didSet {
            AWCore.setBlockWebRTC(blockWebRTC)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var preventDNSLeak: Bool {
        didSet {
            AWCore.setPreventDNSLeak(preventDNSLeak)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var alwaysTrustCellular: Bool {
        didSet {
            AWCore.setAlwaysTrustCellular(alwaysTrustCellular)
            if alwaysTrustCellular, alwaysUntrustCellular {
                alwaysUntrustCellular = false
            }
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var alwaysUntrustCellular: Bool {
        didSet {
            AWCore.setAlwaysUntrustCellular(alwaysUntrustCellular)
            if alwaysUntrustCellular, alwaysTrustCellular {
                alwaysTrustCellular = false
            }
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var trustedSSIDs: [String] {
        didSet {
            AWCore.setTrustedSSIDs(trustedSSIDs)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var hideVPNIcon: Bool {
        didSet {
            AWCore.setHideVPNIcon(hideVPNIcon)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var reflectionEnabled: Bool {
        didSet {
            AWCore.setReflectionEnabled(reflectionEnabled)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var hostMappings: [HostMapping] {
        didSet {
            HostMapping.store(hostMappings)
            DNSHosts.shared.invalidate()
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    var proxyDNSMode: DNSMode {
        didSet {
            AWCore.setProxyDNSMode(proxyDNSMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var proxyDNSUDPServer: String {
        didSet {
            AWCore.setProxyDNSUDPServer(proxyDNSUDPServer)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var proxyDNSDoHURL: String {
        didSet {
            AWCore.setProxyDNSDoHURL(proxyDNSDoHURL)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var echDNSMode: DNSMode {
        didSet {
            AWCore.setECHDNSMode(echDNSMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var echDNSUDPServer: String {
        didSet {
            AWCore.setECHDNSUDPServer(echDNSUDPServer)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var echDNSDoHURL: String {
        didSet {
            AWCore.setECHDNSDoHURL(echDNSDoHURL)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var localRequestDNSMode: DNSMode {
        didSet {
            AWCore.setLocalRequestDNSMode(localRequestDNSMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var localRequestDNSUDPServer: String {
        didSet {
            AWCore.setLocalRequestDNSUDPServer(localRequestDNSUDPServer)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var localRequestDNSDoHURL: String {
        didSet {
            AWCore.setLocalRequestDNSDoHURL(localRequestDNSDoHURL)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var fallbackDNSMode: FallbackDNSMode {
        didSet {
            AWCore.setFallbackDNSMode(fallbackDNSMode)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }

    var fallbackDNSServer: String {
        didSet {
            AWCore.setFallbackDNSServer(fallbackDNSServer)
            AWNotificationCenter.post(.tunnelSettings)
        }
    }
    
    // MARK: - Persist + certificate policy

    var allowInsecure: Bool {
        didSet {
            AWCore.setAllowInsecure(allowInsecure)
            AWNotificationCenter.post(.certificatePolicy)
        }
    }

    // MARK: - Persist + reconnect the tunnel

    var alwaysOnEnabled: Bool {
        didSet {
            AWCore.setAlwaysOnEnabled(alwaysOnEnabled)
            onTunnelBehaviorChange?()
        }
    }

    var excludeAPNs: Bool {
        didSet {
            AWCore.setTunnelExcludeAPNs(excludeAPNs)
            onTunnelBehaviorChange?()
        }
    }

    var excludeCellularServices: Bool {
        didSet {
            AWCore.setTunnelExcludeCellularServices(excludeCellularServices)
            onTunnelBehaviorChange?()
        }
    }

    var excludeDeviceCommunication: Bool {
        didSet {
            AWCore.setTunnelExcludeDeviceCommunication(excludeDeviceCommunication)
            onTunnelBehaviorChange?()
        }
    }

    var excludeLocalNetworks: Bool {
        didSet {
            AWCore.setTunnelExcludeLocalNetworks(excludeLocalNetworks)
            onTunnelBehaviorChange?()
        }
    }

    var includeAllNetworks: Bool {
        didSet {
            AWCore.setTunnelIncludeAllNetworks(includeAllNetworks)
            onTunnelBehaviorChange?()
        }
    }

    init() {
        experimentalEnabled = AWCore.getExperimentalEnabled()
        iCloudSyncEnabled = AWCore.getICloudSyncEnabled()
        homeBackgroundLightStartData = AWCore.getThemeColorData(.homeBackgroundLightStart)
        homeBackgroundLightEndData = AWCore.getThemeColorData(.homeBackgroundLightEnd)
        homeBackgroundDarkStartData = AWCore.getThemeColorData(.homeBackgroundDarkStart)
        homeBackgroundDarkEndData = AWCore.getThemeColorData(.homeBackgroundDarkEnd)
        remnawaveHWIDEnabled = AWCore.getRemnawaveHWIDEnabled()
        showVoyagerCard = AWCore.getShowVoyagerCard()
        statCardBackgroundLightData = AWCore.getThemeColorData(.statCardBackgroundLight)
        statCardBackgroundDarkData = AWCore.getThemeColorData(.statCardBackgroundDark)
        subscriptionDNSMode = AWCore.getSubscriptionDNSMode()
        subscriptionDNSUDPServer = AWCore.getSubscriptionDNSUDPServer()
        subscriptionDNSDoHURL = AWCore.getSubscriptionDNSDoHURL()

        alwaysTrustCellular = AWCore.getAlwaysTrustCellular()
        alwaysUntrustCellular = AWCore.getAlwaysUntrustCellular()
        blockUDP = AWCore.getBlockUDP()
        blockWebRTC = AWCore.getBlockWebRTC()
        echDNSMode = AWCore.getECHDNSMode()
        echDNSUDPServer = AWCore.getECHDNSUDPServer()
        echDNSDoHURL = AWCore.getECHDNSDoHURL()
        fallbackDNSMode = AWCore.getFallbackDNSMode()
        fallbackDNSServer = AWCore.getFallbackDNSServer()
        hideVPNIcon = AWCore.getHideVPNIcon()
        hostMappings = HostMapping.load()
        localRequestDNSMode = AWCore.getLocalRequestDNSMode()
        localRequestDNSUDPServer = AWCore.getLocalRequestDNSUDPServer()
        localRequestDNSDoHURL = AWCore.getLocalRequestDNSDoHURL()
        preventDNSLeak = AWCore.getPreventDNSLeak()
        proxyDNSMode = AWCore.getProxyDNSMode()
        proxyDNSUDPServer = AWCore.getProxyDNSUDPServer()
        proxyDNSDoHURL = AWCore.getProxyDNSDoHURL()
        proxyMode = AWCore.getProxyMode()
        quicPolicy = AWCore.getQUICPolicy()
        reflectionEnabled = AWCore.getReflectionEnabled()
        syntheticAddressExcludedDomainSuffixes = AWCore.getSyntheticAddressExcludedDomainSuffixes()
        trustedNetworkProxyMode = AWCore.getTrustedNetworkProxyMode()
        trustedSSIDs = AWCore.getTrustedSSIDs()
        tunnelExcludedRoutes = AWCore.getTunnelExcludedRoutes()
        tunnelIncludedRoutes = AWCore.getTunnelIncludedRoutes()

        allowInsecure = AWCore.getAllowInsecure()

        alwaysOnEnabled = AWCore.getAlwaysOnEnabled()
        excludeAPNs = AWCore.getTunnelExcludeAPNs()
        excludeCellularServices = AWCore.getTunnelExcludeCellularServices()
        excludeDeviceCommunication = AWCore.getTunnelExcludeDeviceCommunication()
        excludeLocalNetworks = AWCore.getTunnelExcludeLocalNetworks()
        includeAllNetworks = AWCore.getTunnelIncludeAllNetworks()
    }
}
