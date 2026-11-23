//
//  AWCore.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization

nonisolated private let logger = AnywhereLogger(category: "AWCore")

package nonisolated enum AWCore {

    // MARK: - Identifiers

    package enum Identifier {
        #if os(macOS)
        package static let bundle = "com.argsment.Anywhere-Desktop"
        package static let providerBundle = "\(bundle).Extension"
        package static let appGroupSuite = "group.\(bundle)"
        package static let iCloudContainer = "iCloud.com.argsment.Anywhere"
        #else
        package static let bundle = "com.argsment.Anywhere"
        package static let providerBundle = "\(bundle).Network-Extension"
        package static let appGroupSuite = "group.\(bundle)"
        package static let iCloudContainer = "iCloud.\(bundle)"
        #endif
        package static let errorDomain = bundle
    }

    // MARK: - Environment

    package struct Environment: Sendable {
        package var settings: any SettingsStore
        package var dataDirectory: URL
        package var changes: any ChangeChannel
        package var certificateStorage: (any MITMCertificateStorage)?

        package init(
            settings: any SettingsStore,
            dataDirectory: URL,
            changes: any ChangeChannel,
            certificateStorage: (any MITMCertificateStorage)? = nil
        ) {
            self.settings = settings
            self.dataDirectory = dataDirectory
            self.changes = changes
            self.certificateStorage = certificateStorage
        }

        package static let appGroup = Environment(
            settings: UserDefaultsStore(suiteName: Identifier.appGroupSuite),
            dataDirectory: appGroupContainer,
            changes: .darwinNotifications
        )

        package static let appGroupContainer: URL = {
            if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Identifier.appGroupSuite) {
                return container
            }
            logger.error(.awCore, "App Group container unavailable; falling back to Application Support")
            return URL.applicationSupportDirectory.appendingPathComponent(Identifier.bundle, isDirectory: true)
        }()
    }

    package static func bootstrap(_ environment: Environment) {
        precondition(
            !isEnvironmentResolved.load(ordering: .acquiring),
            "AWCore.bootstrap(_:) must run before the first use of AWCore"
        )
        pendingEnvironment.withLock { $0 = environment }
    }

    package static let environment: Environment = {
        isEnvironmentResolved.store(true, ordering: .releasing)
        let environment = pendingEnvironment.withLock { $0 } ?? .appGroup
        migrateLegacySettings(environment.settings)
        environment.settings.register(defaults: [
            .blockWebRTC: true,
            .bypassCountryCode: "",
            .echDNSDoHURL: DNSUpstream.defaultDoHURL,
            .echDNSUDPServer: DNSUpstream.defaultUDPServer,
            .fallbackDNSServer: DNSUpstream.defaultUDPServer,
            .localRequestDNSDoHURL: DNSUpstream.defaultDoHURL,
            .localRequestDNSUDPServer: DNSUpstream.defaultUDPServer,
            .proxyDNSDoHURL: DNSUpstream.defaultDoHURL,
            .proxyDNSUDPServer: DNSUpstream.defaultUDPServer,
            .proxyMode: ProxyMode.routed.rawValue,
            .quicPolicy: QUICPolicy.automatic.rawValue,
            .remnawaveHWID: UUID().uuidString,
            .showVoyagerCard: true,
            .subscriptionDNSDoHURL: DNSUpstream.defaultDoHURL,
            .subscriptionDNSUDPServer: DNSUpstream.defaultUDPServer,
            .syntheticAddressExcludedDomainSuffixes: [String](),
            .trustedCertificateSHA256s: [String](),
        ])
        return environment
    }()

    private static let pendingEnvironment = Mutex<Environment?>(nil)
    private static let isEnvironmentResolved = Atomic<Bool>(false)

    private static var store: any SettingsStore { environment.settings }

    // MARK: - Changes

    package enum Change: String, CaseIterable, Codable, Sendable {
        case activeConfiguration
        case tunnelSettings
        case routing
        case certificatePolicy
        case mitm
    }

    // MARK: - Keys

    fileprivate enum Key: String, CaseIterable {
        case activeConfiguration
        case allowInsecure
        case alwaysOnEnabled
        case blockUDP
        case blockWebRTC
        case bypassCountryCode
        case cellularProxyMode
        case chainLatencyResults
        case detailRevealed
        case echDNSDoHURL
        case echDNSMode
        case echDNSUDPServer
        case experimentalEnabled
        case fallbackDNSMode
        case fallbackDNSServer
        case gatewayDetectionEnabled
        case gatewayDeviceSettings
        case gatewayMITMProfileServerEnabled
        case gatewayModeEnabled
        case hideVPNIcon
        case homeColorScheme
        case hostMappings
        case iCloudSyncEnabled
        case identifier
        case latencyResults
        case localRequestDNSDoHURL
        case localRequestDNSMode
        case localRequestDNSUDPServer
        case mitmEnabled
        case moduleRuleSetAssignments
        case onboardingCompleted
        case preventDNSLeak
        case proxiesPageProxyType
        case proxyDNSDoHURL
        case proxyDNSMode
        case proxyDNSUDPServer
        case proxyMode
        case quicPolicy
        case reflectionEnabled
        case remnawaveHWID
        case remnawaveHWIDEnabled
        case ruleSetAssignments
        case selectedChainId
        case selectedConfigurationId
        case showVoyagerCard
        case ssidProxyModes
        case subscriptionDNSDoHURL
        case subscriptionDNSMode
        case subscriptionDNSUDPServer
        case syntheticAddressExcludedDomainSuffixes
        case trustedCertificateSHA256s
        case tunnelExcludeAPNs
        case tunnelExcludeCellularServices
        case tunnelExcludeDeviceCommunication
        case tunnelExcludedRoutes
        case tunnelExcludeLocalNetworks
        case tunnelIncludeAllNetworks
        case tunnelIncludedRoutes
        case voyagerMembership
    }

    // MARK: - Typed Accessors
    
    // App
    package static func getOnboardingCompleted() -> Bool {
        store.bool(forKey: .onboardingCompleted)
    }

    package static func setOnboardingCompleted(_ value: Bool) {
        store.set(value, forKey: .onboardingCompleted)
    }

    package static func getDetailRevealed() -> Bool {
        store.bool(forKey: .detailRevealed)
    }

    package static func setDetailRevealed(_ value: Bool) {
        store.set(value, forKey: .detailRevealed)
    }

    package static func getProxiesPageProxyType() -> String? {
        store.string(forKey: .proxiesPageProxyType)
    }

    package static func setProxiesPageProxyType(_ rawValue: String) {
        store.set(rawValue, forKey: .proxiesPageProxyType)
    }
    
    package static func getICloudSyncEnabled() -> Bool {
        store.bool(forKey: .iCloudSyncEnabled)
    }

    package static func setICloudSyncEnabled(_ value: Bool) {
        store.set(value, forKey: .iCloudSyncEnabled)
    }
    
    // Voyager
    package static func getVoyagerMembership() -> Bool {
        store.bool(forKey: .voyagerMembership)
    }

    package static func setVoyagerMembership(_ value: Bool) {
        store.set(value, forKey: .voyagerMembership)
    }

    package static func clearVoyagerMembership() {
        store.removeObject(forKey: .voyagerMembership)
    }

    package static func getShowVoyagerCard() -> Bool {
        store.bool(forKey: .showVoyagerCard)
    }

    package static func setShowVoyagerCard(_ value: Bool) {
        store.set(value, forKey: .showVoyagerCard)
    }

    package enum ThemeColorSlot: String {
        case homeBackgroundLightStart
        case homeBackgroundLightEnd
        case homeBackgroundDarkStart
        case homeBackgroundDarkEnd
        case statCardBackgroundLight
        case statCardBackgroundDark
    }
    
    package static func getThemeColorData(_ slot: ThemeColorSlot) -> Data? {
        store.data(forKey: "themeColor.\(slot.rawValue)")
    }

    package static func setThemeColorData(_ slot: ThemeColorSlot, _ data: Data?) {
        let key = "themeColor.\(slot.rawValue)"
        if let data {
            store.set(data, forKey: key)
        } else {
            store.removeObject(forKey: key)
        }
    }

    #if os(macOS)
    package static func getThemeBackgroundStyle() -> String? {
        store.string(forKey: "themeBackgroundStyle")
    }

    package static func setThemeBackgroundStyle(_ rawValue: String?) {
        if let rawValue {
            store.set(rawValue, forKey: "themeBackgroundStyle")
        } else {
            store.removeObject(forKey: "themeBackgroundStyle")
        }
    }
    #endif

    // Tunnel
    package static func getActiveConfigurationData() -> Data? {
        store.data(forKey: .activeConfiguration)
    }

    package static func setActiveConfigurationData(_ data: Data?) {
        if let data {
            store.set(data, forKey: .activeConfiguration)
        } else {
            store.removeObject(forKey: .activeConfiguration)
        }
    }
    
    package static func getSelectedConfigurationId() -> UUID? {
        store.string(forKey: .selectedConfigurationId).flatMap(UUID.init(uuidString:))
    }
    
    package static func setSelectedConfigurationId(_ id: UUID?) {
        if let id {
            store.set(id.uuidString, forKey: .selectedConfigurationId)
        } else {
            store.removeObject(forKey: .selectedConfigurationId)
        }
    }

    package static func getSelectedChainId() -> UUID? {
        store.string(forKey: .selectedChainId).flatMap(UUID.init(uuidString:))
    }
    
    package static func setSelectedChainId(_ id: UUID?) {
        if let id {
            store.set(id.uuidString, forKey: .selectedChainId)
        } else {
            store.removeObject(forKey: .selectedChainId)
        }
    }

    // Latency
    package static func getLatencyResultsData() -> Data? {
        store.data(forKey: .latencyResults)
    }

    package static func setLatencyResultsData(_ data: Data) {
        store.set(data, forKey: .latencyResults)
    }

    package static func getChainLatencyResultsData() -> Data? {
        store.data(forKey: .chainLatencyResults)
    }

    package static func setChainLatencyResultsData(_ data: Data) {
        store.set(data, forKey: .chainLatencyResults)
    }

    // Settings
    package static func getProxyMode() -> ProxyMode {
        ProxyMode(rawValue: store.string(forKey: .proxyMode)!) ?? .routed
    }
    
    package static func setProxyMode(_ proxyMode: ProxyMode) {
        store.set(proxyMode.rawValue, forKey: .proxyMode)
    }
    
    package static func getAlwaysOnEnabled() -> Bool {
        store.bool(forKey: .alwaysOnEnabled)
    }

    package static func setAlwaysOnEnabled(_ value: Bool) {
        store.set(value, forKey: .alwaysOnEnabled)
    }
    
    package static func getTunnelIncludeAllNetworks() -> Bool {
        store.bool(forKey: .tunnelIncludeAllNetworks)
    }

    package static func setTunnelIncludeAllNetworks(_ value: Bool) {
        store.set(value, forKey: .tunnelIncludeAllNetworks)
    }

    package static func getTunnelExcludeLocalNetworks() -> Bool {
        if let value = store.object(forKey: .tunnelExcludeLocalNetworks) as? Bool {
            return value
        }
        return true
    }

    package static func setTunnelExcludeLocalNetworks(_ value: Bool) {
        store.set(value, forKey: .tunnelExcludeLocalNetworks)
    }

    package static func getTunnelExcludeAPNs() -> Bool {
        if let value = store.object(forKey: .tunnelExcludeAPNs) as? Bool {
            return value
        }
        return true
    }

    package static func setTunnelExcludeAPNs(_ value: Bool) {
        store.set(value, forKey: .tunnelExcludeAPNs)
    }

    package static func getTunnelExcludeCellularServices() -> Bool {
        if let value = store.object(forKey: .tunnelExcludeCellularServices) as? Bool {
            return value
        }
        return true
    }

    package static func setTunnelExcludeCellularServices(_ value: Bool) {
        store.set(value, forKey: .tunnelExcludeCellularServices)
    }

    package static func getTunnelExcludeDeviceCommunication() -> Bool {
        if let value = store.object(forKey: .tunnelExcludeDeviceCommunication) as? Bool {
            return value
        }
        return true
    }

    package static func setTunnelExcludeDeviceCommunication(_ value: Bool) {
        store.set(value, forKey: .tunnelExcludeDeviceCommunication)
    }

    package static func getGatewayModeEnabled() -> Bool {
        store.bool(forKey: .gatewayModeEnabled)
    }

    package static func setGatewayModeEnabled(_ value: Bool) {
        store.set(value, forKey: .gatewayModeEnabled)
    }

    package static func getGatewayDetectionEnabled() -> Bool {
        store.bool(forKey: .gatewayDetectionEnabled)
    }

    package static func setGatewayDetectionEnabled(_ value: Bool) {
        store.set(value, forKey: .gatewayDetectionEnabled)
    }

    package static func getGatewayMITMProfileServerEnabled() -> Bool {
        store.bool(forKey: .gatewayMITMProfileServerEnabled)
    }

    package static func setGatewayMITMProfileServerEnabled(_ value: Bool) {
        store.set(value, forKey: .gatewayMITMProfileServerEnabled)
    }

    package static func getGatewayDeviceSettings() -> [GatewayDeviceSettings] {
        let entries = store.object(forKey: .gatewayDeviceSettings) as? [[String: Any]] ?? []
        return entries.compactMap { entry in
            guard let address = entry["address"] as? String else { return nil }
            return GatewayDeviceSettings(
                address: address,
                proxyMode: (entry["proxyMode"] as? String).flatMap(ProxyMode.init),
                mitmEnabled: entry["mitmEnabled"] as? Bool ?? false
            )
        }
    }

    package static func setGatewayDeviceSettings(_ gatewayDeviceSettings: [GatewayDeviceSettings]) {
        let entries = gatewayDeviceSettings.map { settings in
            var entry: [String: Any] = ["address": settings.address, "mitmEnabled": settings.mitmEnabled]
            entry["proxyMode"] = settings.proxyMode?.rawValue
            return entry
        }
        store.set(entries, forKey: .gatewayDeviceSettings)
    }

    package static func getTunnelIncludedRoutes() -> [String] {
        store.stringArray(forKey: .tunnelIncludedRoutes) ?? []
    }

    package static func setTunnelIncludedRoutes(_ routes: [String]) {
        store.set(routes, forKey: .tunnelIncludedRoutes)
    }

    package static func getTunnelExcludedRoutes() -> [String] {
        store.stringArray(forKey: .tunnelExcludedRoutes) ?? []
    }

    package static func setTunnelExcludedRoutes(_ routes: [String]) {
        store.set(routes, forKey: .tunnelExcludedRoutes)
    }

    package static func getSyntheticAddressExcludedDomainSuffixes() -> [String] {
        store.stringArray(forKey: .syntheticAddressExcludedDomainSuffixes) ?? []
    }

    package static func setSyntheticAddressExcludedDomainSuffixes(_ suffixes: [String]) {
        store.set(suffixes, forKey: .syntheticAddressExcludedDomainSuffixes)
    }
    
    package static func getSubscriptionDNSMode() -> DNSMode {
        store.string(forKey: .subscriptionDNSMode).flatMap(DNSMode.init(rawValue:)) ?? .default
    }

    package static func setSubscriptionDNSMode(_ value: DNSMode) {
        store.set(value.rawValue, forKey: .subscriptionDNSMode)
    }

    package static func getSubscriptionDNSUDPServer() -> String {
        store.string(forKey: .subscriptionDNSUDPServer)!
    }

    package static func setSubscriptionDNSUDPServer(_ value: String) {
        store.set(value, forKey: .subscriptionDNSUDPServer)
    }

    package static func getSubscriptionDNSDoHURL() -> String {
        store.string(forKey: .subscriptionDNSDoHURL)!
    }

    package static func setSubscriptionDNSDoHURL(_ value: String) {
        store.set(value, forKey: .subscriptionDNSDoHURL)
    }

    package static func getHostMappingsData() -> Data? {
        store.data(forKey: .hostMappings)
    }

    package static func setHostMappingsData(_ data: Data?) {
        if let data {
            store.set(data, forKey: .hostMappings)
        } else {
            store.removeObject(forKey: .hostMappings)
        }
    }

    package static func getFallbackDNSMode() -> FallbackDNSMode {
        store.string(forKey: .fallbackDNSMode).flatMap(FallbackDNSMode.init(rawValue:)) ?? .default
    }

    package static func setFallbackDNSMode(_ value: FallbackDNSMode) {
        store.set(value.rawValue, forKey: .fallbackDNSMode)
    }

    package static func getFallbackDNSServer() -> String {
        store.string(forKey: .fallbackDNSServer)!
    }

    package static func setFallbackDNSServer(_ value: String) {
        store.set(value, forKey: .fallbackDNSServer)
    }

    package static func getProxyDNSMode() -> DNSMode {
        store.string(forKey: .proxyDNSMode).flatMap(DNSMode.init(rawValue:)) ?? .default
    }

    package static func setProxyDNSMode(_ value: DNSMode) {
        store.set(value.rawValue, forKey: .proxyDNSMode)
    }

    package static func getProxyDNSUDPServer() -> String {
        store.string(forKey: .proxyDNSUDPServer)!
    }

    package static func setProxyDNSUDPServer(_ value: String) {
        store.set(value, forKey: .proxyDNSUDPServer)
    }

    package static func getProxyDNSDoHURL() -> String {
        store.string(forKey: .proxyDNSDoHURL)!
    }

    package static func setProxyDNSDoHURL(_ value: String) {
        store.set(value, forKey: .proxyDNSDoHURL)
    }

    package static func getECHDNSMode() -> DNSMode {
        store.string(forKey: .echDNSMode).flatMap(DNSMode.init(rawValue:)) ?? .default
    }

    package static func setECHDNSMode(_ value: DNSMode) {
        store.set(value.rawValue, forKey: .echDNSMode)
    }

    package static func getECHDNSUDPServer() -> String {
        store.string(forKey: .echDNSUDPServer)!
    }

    package static func setECHDNSUDPServer(_ value: String) {
        store.set(value, forKey: .echDNSUDPServer)
    }

    package static func getECHDNSDoHURL() -> String {
        store.string(forKey: .echDNSDoHURL)!
    }

    package static func setECHDNSDoHURL(_ value: String) {
        store.set(value, forKey: .echDNSDoHURL)
    }

    package static func getLocalRequestDNSMode() -> DNSMode {
        store.string(forKey: .localRequestDNSMode).flatMap(DNSMode.init(rawValue:)) ?? .default
    }

    package static func setLocalRequestDNSMode(_ value: DNSMode) {
        store.set(value.rawValue, forKey: .localRequestDNSMode)
    }

    package static func getLocalRequestDNSUDPServer() -> String {
        store.string(forKey: .localRequestDNSUDPServer)!
    }

    package static func setLocalRequestDNSUDPServer(_ value: String) {
        store.set(value, forKey: .localRequestDNSUDPServer)
    }

    package static func getLocalRequestDNSDoHURL() -> String {
        store.string(forKey: .localRequestDNSDoHURL)!
    }

    package static func setLocalRequestDNSDoHURL(_ value: String) {
        store.set(value, forKey: .localRequestDNSDoHURL)
    }

    package static func getSubscriptionDNSUpstream() -> DNSUpstream {
        DNSUpstream(
            mode: getSubscriptionDNSMode(),
            udpServer: getSubscriptionDNSUDPServer(),
            dohURL: getSubscriptionDNSDoHURL()
        )
    }
    
    package static func getFallbackDNSUpstream() -> DNSUpstream {
        switch getFallbackDNSMode() {
        case .default: return .defaultUDP
        case .udp: return DNSUpstream.parseUDP(getFallbackDNSServer()) ?? .defaultUDP
        }
    }

    package static func getProxyDNSUpstream() -> DNSUpstream {
        DNSUpstream(
            mode: getProxyDNSMode(),
            udpServer: getProxyDNSUDPServer(),
            dohURL: getProxyDNSDoHURL()
        )
    }

    package static func getECHDNSUpstream() -> DNSUpstream {
        DNSUpstream(
            mode: getECHDNSMode(),
            udpServer: getECHDNSUDPServer(),
            dohURL: getECHDNSDoHURL()
        )
    }

    package static func getLocalRequestDNSUpstream() -> DNSUpstream {
        DNSUpstream(
            mode: getLocalRequestDNSMode(),
            udpServer: getLocalRequestDNSUDPServer(),
            dohURL: getLocalRequestDNSDoHURL()
        )
    }
    
    package static func getBlockUDP() -> Bool {
        store.bool(forKey: .blockUDP)
    }

    package static func setBlockUDP(_ value: Bool) {
        store.set(value, forKey: .blockUDP)
    }

    package static func getQUICPolicy() -> QUICPolicy {
        store.string(forKey: .quicPolicy).flatMap(QUICPolicy.init(rawValue:)) ?? .blocked
    }

    package static func setQUICPolicy(_ value: QUICPolicy) {
        store.set(value.rawValue, forKey: .quicPolicy)
    }

    package static func getBlockWebRTC() -> Bool {
        store.bool(forKey: .blockWebRTC)
    }

    package static func setBlockWebRTC(_ value: Bool) {
        store.set(value, forKey: .blockWebRTC)
    }

    package static func getPreventDNSLeak() -> Bool {
        store.bool(forKey: .preventDNSLeak)
    }

    package static func setPreventDNSLeak(_ value: Bool) {
        store.set(value, forKey: .preventDNSLeak)
    }

    package static func getBypassCountryCode() -> String {
        store.string(forKey: .bypassCountryCode)!
    }

    package static func setBypassCountryCode(_ value: String) {
        store.set(value, forKey: .bypassCountryCode)
    }
    
    package static func getRoutingRuleSetAssignments() -> [String: String] {
        store.dictionary(forKey: .ruleSetAssignments) as? [String: String] ?? [:]
    }

    package static func setRoutingRuleSetAssignments(_ assignments: [String: String]) {
        store.set(assignments, forKey: .ruleSetAssignments)
    }
    
    package static func getModuleRoutingRuleSetAssignments() -> [String: String] {
        store.dictionary(forKey: .moduleRuleSetAssignments) as? [String: String] ?? [:]
    }

    package static func setModuleRoutingRuleSetAssignments(_ assignments: [String: String]) {
        store.set(assignments, forKey: .moduleRuleSetAssignments)
    }

    package static func getAllowInsecure() -> Bool {
        store.bool(forKey: .allowInsecure)
    }

    package static func setAllowInsecure(_ value: Bool) {
        store.set(value, forKey: .allowInsecure)
    }

    package static func getTrustedCertificateFingerprints() -> [String] {
        store.stringArray(forKey: .trustedCertificateSHA256s)!
    }

    package static func setTrustedCertificateFingerprints(_ fingerprints: [String]) {
        store.set(fingerprints, forKey: .trustedCertificateSHA256s)
    }

    package static func getCellularProxyMode() -> ProxyMode? {
        store.string(forKey: .cellularProxyMode).flatMap(ProxyMode.init)
    }

    package static func setCellularProxyMode(_ proxyMode: ProxyMode?) {
        store.set(proxyMode?.rawValue, forKey: .cellularProxyMode)
    }

    package static func getSSIDProxyModes() -> [SSIDProxyMode] {
        let entries = store.object(forKey: .ssidProxyModes) as? [[String: String]] ?? []
        return entries.compactMap { entry in
            guard let ssid = entry["ssid"], let proxyMode = entry["proxyMode"].flatMap(ProxyMode.init) else { return nil }
            return SSIDProxyMode(ssid: ssid, proxyMode: proxyMode)
        }
    }

    package static func setSSIDProxyModes(_ ssidProxyModes: [SSIDProxyMode]) {
        store.set(ssidProxyModes.map { ["ssid": $0.ssid, "proxyMode": $0.proxyMode.rawValue] }, forKey: .ssidProxyModes)
    }

    package static func getExperimentalEnabled() -> Bool {
        store.bool(forKey: .experimentalEnabled)
    }

    package static func setExperimentalEnabled(_ value: Bool) {
        store.set(value, forKey: .experimentalEnabled)
    }

    package static func getHideVPNIcon() -> Bool {
        store.bool(forKey: .hideVPNIcon)
    }

    package static func setHideVPNIcon(_ value: Bool) {
        store.set(value, forKey: .hideVPNIcon)
    }

    package static func getReflectionEnabled() -> Bool {
        store.bool(forKey: .reflectionEnabled)
    }

    package static func setReflectionEnabled(_ value: Bool) {
        store.set(value, forKey: .reflectionEnabled)
    }

    package static func getRemnawaveHWIDEnabled() -> Bool {
        store.bool(forKey: .remnawaveHWIDEnabled)
    }

    package static func setRemnawaveHWIDEnabled(_ value: Bool) {
        store.set(value, forKey: .remnawaveHWIDEnabled)
        if value {
            store.set(UUID().uuidString, forKey: .remnawaveHWID)
        }
    }
    
    package static func getRemnawaveHWID() -> String {
        store.string(forKey: .remnawaveHWID)!
    }

    // MARK: - Payload Files

    private static let routingDataURL = environment.dataDirectory.appendingPathComponent("routing.bin")
    private static let mitmDataURL = environment.dataDirectory.appendingPathComponent("mitm.bin")

    private static func write(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(macOS)
        try data.write(to: url, options: [.atomic])
        #else
        try data.write(to: url, options: [.atomic, .noFileProtection])
        #endif
    }

    package static func getRoutingData() -> Data? {
        try? Data(contentsOf: routingDataURL, options: .mappedIfSafe)
    }

    package static func setRoutingData(_ data: Data) {
        do {
            try write(data, to: routingDataURL)
            store.removeObject(forKey: "routingData")
        } catch {
            logger.report(.store, error: AnywhereError.store(.saveFailed(.routingPayload, underlying: error)))
        }
    }

    package static func getMITMData() -> Data? {
        try? Data(contentsOf: mitmDataURL, options: .mappedIfSafe)
    }

    package static func setMITMData(_ data: Data) {
        do {
            try write(data, to: mitmDataURL)
        } catch {
            logger.report(.store, error: AnywhereError.store(.saveFailed(.mitmPayload, underlying: error)))
        }
    }

    package static func getMITMEnabled() -> Bool {
        store.bool(forKey: .mitmEnabled)
    }

    package static func setMITMEnabled(_ value: Bool) {
        store.set(value, forKey: .mitmEnabled)
    }

    // MARK: - Snapshot

    package static func settingsSnapshot() throws -> Data {
        var values: [String: Any] = [:]
        for key in Key.allCases {
            values[key.rawValue] = store.object(forKey: key)
        }
        return try PropertyListSerialization.data(fromPropertyList: values, format: .binary, options: 0)
    }

    package static func applySettingsSnapshot(_ data: Data) throws {
        guard let values = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw AnywhereError.store(.corrupted(.settings, detail: nil))
        }
        store.merge(Dictionary(uniqueKeysWithValues: Key.allCases.map { ($0.rawValue, values[$0.rawValue]) }))
        migrateLegacySettings(store)
    }

    // MARK: - Legacy Migrations

    private static func migrateLegacySettings(_ store: any SettingsStore) {
        migratePlainDNSToUDP(store)
        migrateTrustedNetworks(store)
    }

    private static func migrateTrustedNetworks(_ store: any SettingsStore) {
        if let ssids = store.stringArray(forKey: "trustedSSIDs") {
            if !ssids.isEmpty, store.object(forKey: .ssidProxyModes) == nil {
                store.set(ssids.map { ["ssid": $0, "proxyMode": ProxyMode.direct.rawValue] }, forKey: .ssidProxyModes)
            }
            store.removeObject(forKey: "trustedSSIDs")
        }

        if store.object(forKey: .cellularProxyMode) == nil {
            if store.bool(forKey: "alwaysTrustCellular") {
                store.set(ProxyMode.direct.rawValue, forKey: .cellularProxyMode)
            } else if store.bool(forKey: "alwaysUntrustCellular") {
                store.set(ProxyMode.global.rawValue, forKey: .cellularProxyMode)
            }
        }
        store.removeObject(forKey: "alwaysTrustCellular")
        store.removeObject(forKey: "alwaysUntrustCellular")
    }

    /// Nov 2026: the "Plain" DNS mode was renamed to "UDP".
    private static func migratePlainDNSToUDP(_ store: any SettingsStore) {
        let modeKeys: [Key] = [
            .echDNSMode,
            .fallbackDNSMode,
            .localRequestDNSMode,
            .proxyDNSMode,
            .subscriptionDNSMode,
        ]
        for key in modeKeys where store.string(forKey: key) == "plain" {
            store.set("udp", forKey: key)
        }

        let serverKeys: [(String, Key)] = [
            ("echDNSPlainServer", .echDNSUDPServer),
            ("localRequestDNSPlainServer", .localRequestDNSUDPServer),
            ("proxyDNSPlainServer", .proxyDNSUDPServer),
            ("subscriptionDNSPlainServer", .subscriptionDNSUDPServer),
        ]
        for (legacyKey, key) in serverKeys {
            guard let server = store.string(forKey: legacyKey) else { continue }
            store.set(server, forKey: key)
            store.removeObject(forKey: legacyKey)
        }
    }
}

// MARK: - Key-Typed Access

fileprivate extension SettingsStore {
    func object(forKey key: AWCore.Key) -> Any? { object(forKey: key.rawValue) }
    func bool(forKey key: AWCore.Key) -> Bool { bool(forKey: key.rawValue) }
    func string(forKey key: AWCore.Key) -> String? { string(forKey: key.rawValue) }
    func stringArray(forKey key: AWCore.Key) -> [String]? { stringArray(forKey: key.rawValue) }
    func data(forKey key: AWCore.Key) -> Data? { data(forKey: key.rawValue) }
    func dictionary(forKey key: AWCore.Key) -> [String: Any]? { dictionary(forKey: key.rawValue) }
    func set(_ value: Any?, forKey key: AWCore.Key) { set(value, forKey: key.rawValue) }
    func removeObject(forKey key: AWCore.Key) { removeObject(forKey: key.rawValue) }

    func register(defaults: [AWCore.Key: Any]) {
        register(defaults: Dictionary(uniqueKeysWithValues: defaults.map { ($0.key.rawValue, $0.value) }))
    }
}
