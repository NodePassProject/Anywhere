//
//  ListItems.swift
//  Anywhere
//
//  Created by NodePassProject on 6/5/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package final class ProxyListItem: Identifiable {
    package nonisolated let id: UUID
    package nonisolated let subscriptionId: UUID?
    package var name: String
    package var protocolName: String
    package var networkTag: String?
    package var transportLayerTag: String?
    package var securityLayerTag: String?
    package var isVision: Bool
    package var isMorph: Bool
    package var isTsumux: Bool
    package var isSelected: Bool
    package var latency: LatencyResult?

    package func tags(morphLabel: String) -> [String] {
        var result = [protocolName]
        if let transportLayerTag { result.append(transportLayerTag) }
        if let securityLayerTag { result.append(securityLayerTag) }
        if isVision { result.append("Vision") }
        if isMorph { result.append(morphLabel) }
        if isTsumux { result.append("Tsumux") }
        return result
    }

    package init(_ configuration: ProxyConfiguration, isSelected: Bool, latency: LatencyResult?) {
        id = configuration.id
        subscriptionId = configuration.subscriptionId
        name = configuration.name
        protocolName = configuration.outboundProtocol.name
        networkTag = configuration.displayNetworkTag
        transportLayerTag = configuration.displayTransportLayerTag
        securityLayerTag = configuration.displaySecurityLayerTag
        isVision = configuration.hasVisionFlow
        isMorph = configuration.nowhereMorph
        isTsumux = configuration.sudokuTsumux
        self.isSelected = isSelected
        self.latency = latency
    }
    
    package func update(_ configuration: ProxyConfiguration, isSelected: Bool, latency: LatencyResult?) {
        if name != configuration.name { name = configuration.name }
        if protocolName != configuration.outboundProtocol.name { protocolName = configuration.outboundProtocol.name }
        if networkTag != configuration.displayNetworkTag { networkTag = configuration.displayNetworkTag }
        if transportLayerTag != configuration.displayTransportLayerTag { transportLayerTag = configuration.displayTransportLayerTag }
        if securityLayerTag != configuration.displaySecurityLayerTag { securityLayerTag = configuration.displaySecurityLayerTag }
        if isVision != configuration.hasVisionFlow { isVision = configuration.hasVisionFlow }
        if isMorph != configuration.nowhereMorph { isMorph = configuration.nowhereMorph }
        if isTsumux != configuration.sudokuTsumux { isTsumux = configuration.sudokuTsumux }
        if self.isSelected != isSelected { self.isSelected = isSelected }
        if self.latency != latency { self.latency = latency }
    }
}

@MainActor
@Observable
package final class ChainListItem: Identifiable {
    package nonisolated let id: UUID
    package var name: String
    package var proxyNames: [String]
    package var isValid: Bool
    package var entryAddress: String?
    package var exitAddress: String?
    package var isSelected: Bool
    package var latency: LatencyResult?

    package var infoText: String {
        var text = String(localized: "\(proxyNames.count) proxie(s)", bundle: .module)
        if let entryAddress, let exitAddress {
            text += " · \(entryAddress) → \(exitAddress)"
        }
        return text
    }

    package init(_ chain: ProxyChain, configurations: [ProxyConfiguration], isSelected: Bool, latency: LatencyResult?) {
        let displayInfo = chain.listDisplayInfo(configurations: configurations)
        id = chain.id
        name = chain.name
        proxyNames = displayInfo.names
        isValid = displayInfo.isValid
        entryAddress = displayInfo.entry
        exitAddress = displayInfo.exit
        self.isSelected = isSelected
        self.latency = latency
    }
    
    package func update(_ chain: ProxyChain, configurations: [ProxyConfiguration], isSelected: Bool, latency: LatencyResult?) {
        let d = chain.listDisplayInfo(configurations: configurations)
        if name != chain.name { name = chain.name }
        if proxyNames != d.names { proxyNames = d.names }
        if isValid != d.isValid { isValid = d.isValid }
        if entryAddress != d.entry { entryAddress = d.entry }
        if exitAddress != d.exit { exitAddress = d.exit }
        if self.isSelected != isSelected { self.isSelected = isSelected }
        if self.latency != latency { self.latency = latency }
    }
}
