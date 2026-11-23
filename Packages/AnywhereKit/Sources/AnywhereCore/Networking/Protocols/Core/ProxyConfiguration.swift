//
//  ProxyConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation

package nonisolated enum OutboundProtocol: String, Codable, CaseIterable {
    case nowhere
    case vless
    case hysteria
    case sudoku
    case trojan
    case anytls
    case shadowsocks
    case socks5
    case rfc
    case direct

    package enum InitialDataPolicy: Equatable {
        case none
        case unbounded

        package func prefixLength(for availableBytes: Int) -> Int {
            switch self {
            case .none: return 0
            case .unbounded: return availableBytes
            }
        }
    }
    
    package var initialDataPolicy: InitialDataPolicy {
        switch self {
        case .nowhere, .vless, .sudoku:
            return .unbounded
        case .hysteria, .trojan, .anytls, .shadowsocks, .socks5, .rfc, .direct:
            return .none
        }
    }
    
    package func upstreamNetwork(for downstream: ProxyNetwork) -> ProxyNetwork? {
        switch self {
        case .nowhere, .hysteria:
            return .udp
        case .vless, .trojan, .anytls, .socks5:
            return .tcp
        case .shadowsocks, .direct:
            return downstream
        case .sudoku, .rfc:
            return downstream == .tcp ? .tcp : nil
        }
    }

    package var name: String {
        switch self {
        case .nowhere:
            "Nowhere"
        case .vless:
            "VLESS"
        case .hysteria:
            "Hysteria"
        case .sudoku:
            "Sudoku"
        case .trojan:
            "Trojan"
        case .anytls:
            "AnyTLS"
        case .shadowsocks:
            "Shadowsocks"
        case .socks5:
            "SOCKS5"
        case .rfc:
            "RFC"
        case .direct:
            "Direct"
        }
    }
}

// MARK: - Outbound Protocol Configuration

package nonisolated enum Outbound: Hashable, Sendable {
    case nowhere(NowhereConfiguration)
    case vless(VLESSConfiguration)
    case hysteria(HysteriaConfiguration)
    case sudoku(SudokuConfiguration)
    case trojan(TrojanConfiguration)
    case anytls(AnyTLSConfiguration)
    case shadowsocks(ShadowsocksConfiguration)
    case socks5(SOCKS5Configuration)
    case rfc(RFCConfiguration)
    case direct(DirectConfiguration)

    package var outboundProtocol: OutboundProtocol {
        switch self {
        case .nowhere:      .nowhere
        case .vless:        .vless
        case .hysteria:     .hysteria
        case .sudoku:       .sudoku
        case .trojan:       .trojan
        case .anytls:       .anytls
        case .shadowsocks:  .shadowsocks
        case .socks5:       .socks5
        case .rfc:          .rfc
        case .direct:       .direct
        }
    }
}

// MARK: - Generic Security Layer Configuration

package nonisolated enum GenericSecurityLayer: Hashable, Sendable {
    case tls(TLSConfiguration)
    case none
    
    package var tag: String {
        switch self {
        case .tls:  "tls"
        case .none: "none"
        }
    }
    
    package var tlsConfiguration: TLSConfiguration? {
        if case .tls(let tls) = self { return tls }
        return nil
    }
}

nonisolated extension GenericSecurityLayer: Codable {
    private enum CodingKeys: String, CodingKey {
        case type, tls
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        switch type {
        case "tls":     self = .tls(try container.decode(TLSConfiguration.self, forKey: .tls))
        case "none":    self = .none
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: container,
                debugDescription: "Unsupported security layer: \(type)"
            )
        }
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(tag, forKey: .type)
        if case .tls(let tls) = self {
            try container.encode(tls, forKey: .tls)
        }
    }
}

// MARK: - ProxyConfiguration

package nonisolated struct ProxyConfiguration: Identifiable, Hashable, Codable, Sendable, SoftDeletable {
    package let id: UUID
    package let name: String
    package let serverAddress: String
    package let serverPort: UInt16
    package let resolvedIP: String?
    package let subscriptionId: UUID?
    package let outbound: Outbound
    package let chain: [ProxyConfiguration]?
    package var updatedAt: Date
    package var deletedAt: Date? = nil

    package var connectAddress: String { resolvedIP ?? serverAddress }

    package var outboundProtocol: OutboundProtocol { outbound.outboundProtocol }

    package var isDirect: Bool { outboundProtocol == .direct }
    
    package var genericSecurityLayer: GenericSecurityLayer {
        switch outbound {
        case .nowhere:                       .tls(NowhereConfiguration.tlsConfiguration(for: serverAddress))
        case .trojan(let configuration):    configuration.securityLayer
        case .anytls(let configuration):    configuration.securityLayer
        case .rfc(let configuration):       configuration.securityLayer
        default:                            .none
        }
    }
    
    package var displayNetworkTag: String? {
        let tag: String?
        switch outboundProtocol {
        case .nowhere:
            tag = nowhereNetwork.rawValue.uppercased()
        case .vless:
            tag = vless?.displayNetworkTag
        case .hysteria:         tag = "UDP"
        case .sudoku:
            tag = sudokuTsumuxOverUDP ? "UDP" : "TCP"
        case .trojan:           tag = "TCP"
        case .anytls:           tag = "TCP"
        case .shadowsocks:      tag = nil
        case .socks5:           tag = nil
        case .rfc:              tag = "TCP"
        case .direct:           tag = nil
        }
        return tag
    }

    package var displayTransportLayerTag: String? {
        vless?.displayTransportLayerTag
    }

    package var displaySecurityLayerTag: String? {
        let tag: String?
        switch outboundProtocol {
        case .nowhere:
            tag = "TLS"
        case .vless:
            tag = vless?.displaySecurityLayerTag
        case .hysteria:         tag = "TLS"
        case .trojan, .anytls, .rfc:
            switch genericSecurityLayer {
            case .none:         tag = nil
            case .tls:          tag = "TLS"
            }
        default:                tag = nil
        }
        return tag
    }
    
    package var nowhereNetwork: NowhereNetwork {
        if case .nowhere(let configuration) = outbound { return configuration.network }
        return .tcp
    }

    package var nowhereMorph: Bool {
        if case .nowhere(let configuration) = outbound { return configuration.morph }
        return false
    }
    
    package var vless: VLESSConfiguration? {
        if case .vless(let configuration) = outbound { return configuration }
        return nil
    }

    package var anytls: AnyTLSConfiguration? {
        if case .anytls(let configuration) = outbound { return configuration }
        return nil
    }

    package var hasVisionFlow: Bool { vless?.hasVisionFlow ?? false }
    
    package var xrayTransportLayer: XrayTransportLayer { vless?.transport ?? .raw }

    package var xraySecurityLayer: XraySecurityLayer { vless?.security ?? .none }

    package var isXHTTPOverHTTP3: Bool { vless?.isXHTTPOverHTTP3 ?? false }
    
    package var isQUICTransport: Bool {
        switch outbound {
        case .nowhere(let configuration):
            configuration.network == .udp
        case .hysteria:
            true
        case .vless(let configuration):
            configuration.isXHTTPOverHTTP3
        case .sudoku, .trojan, .anytls, .shadowsocks, .socks5, .rfc, .direct:
            false
        }
    }

    package var dialsOwnChain: Bool {
        switch outbound {
        case .anytls, .rfc, .sudoku, .hysteria, .direct:
            true
        case .nowhere:
            isQUICTransport
        case .vless:
            if case .xhttp = xrayTransportLayer { true } else { false }
        case .trojan, .shadowsocks, .socks5:
            false
        }
    }

    package func upstreamNetwork(for downstream: ProxyNetwork) -> ProxyNetwork? {
        if isXHTTPOverHTTP3 { return .udp }
        if sudokuTsumux { return .tcp }
        if outboundProtocol == .nowhere {
            return nowhereNetwork == .udp ? .udp : .tcp
        }
        return outboundProtocol.upstreamNetwork(for: downstream)
    }

    package var relaysUDP: Bool {
        guard outboundProtocol != .rfc else { return false }
        guard let chain, !chain.isEmpty else { return true }
        guard let lastDeliver = upstreamNetwork(for: .udp) else { return false }
        return (try? ProxyClient.computeChainHopNetworks(chain: chain, lastDeliver: lastDeliver).get()) != nil
    }

    package init(
        id: UUID = UUID(),
        name: String,
        serverAddress: String,
        serverPort: UInt16,
        resolvedIP: String? = nil,
        subscriptionId: UUID? = nil,
        outbound: Outbound,
        chain: [ProxyConfiguration]? = nil,
        updatedAt: Date = .now
    ) {
        self.id = id
        self.name = name
        self.serverAddress = serverAddress
        self.serverPort = serverPort
        self.resolvedIP = resolvedIP
        self.subscriptionId = subscriptionId
        self.outbound = outbound
        self.chain = chain
        self.updatedAt = updatedAt
    }

    package func withChain(_ chain: [ProxyConfiguration]?) -> ProxyConfiguration {
        ProxyConfiguration(
            id: id, name: name, serverAddress: serverAddress, serverPort: serverPort,
            resolvedIP: resolvedIP, subscriptionId: subscriptionId,
            outbound: outbound, chain: chain, updatedAt: updatedAt
        )
    }

    package func withResolvedIP(_ resolvedIP: String?) -> ProxyConfiguration {
        ProxyConfiguration(
            id: id, name: name, serverAddress: serverAddress, serverPort: serverPort,
            resolvedIP: resolvedIP, subscriptionId: subscriptionId,
            outbound: outbound, chain: chain, updatedAt: updatedAt
        )
    }
    
    package func contentEquals(_ other: ProxyConfiguration) -> Bool {
        name == other.name &&
        serverAddress == other.serverAddress &&
        serverPort == other.serverPort &&
        outbound == other.outbound &&
        chain == other.chain
    }

    // MARK: - Codable

    private enum CodingKeys: String, CodingKey {
        case id, name, serverAddress, serverPort, resolvedIP, subscriptionId
        case outbound
        case chain
        case updatedAt
        case deletedAt
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)

        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        serverAddress = try container.decode(String.self, forKey: .serverAddress)
        serverPort = try container.decode(UInt16.self, forKey: .serverPort)
        resolvedIP = try container.decodeIfPresent(String.self, forKey: .resolvedIP)
        subscriptionId = try container.decodeIfPresent(UUID.self, forKey: .subscriptionId)
        outbound = try container.decode(Outbound.self, forKey: .outbound)
        chain = try container.decodeIfPresent([ProxyConfiguration].self, forKey: .chain)
        deletedAt = try container.decodeIfPresent(Date.self, forKey: .deletedAt)
        updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? deletedAt ?? .distantPast
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)

        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(serverAddress, forKey: .serverAddress)
        try container.encode(serverPort, forKey: .serverPort)
        try container.encodeIfPresent(resolvedIP, forKey: .resolvedIP)
        try container.encodeIfPresent(subscriptionId, forKey: .subscriptionId)

        try container.encode(outbound, forKey: .outbound)

        try container.encodeIfPresent(chain, forKey: .chain)
        try container.encode(updatedAt, forKey: .updatedAt)
        try container.encodeIfPresent(deletedAt, forKey: .deletedAt)
    }
}
