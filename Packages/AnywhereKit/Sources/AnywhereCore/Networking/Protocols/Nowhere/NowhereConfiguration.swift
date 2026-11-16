//
//  NowhereConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 5/30/26.
//

import Foundation

package nonisolated enum NowhereNetwork: String, Codable, CaseIterable, Sendable {
    case tcp
    case udp
}

package nonisolated enum NowhereMorphPrelude: String, Codable, CaseIterable, Sendable {
    case fade
    case full8
    case low7

    package var displayName: String {
        switch self {
        case .fade: String(localized: "Fading Random", bundle: .module)
        case .full8: String(localized: "8-bit Random", bundle: .module)
        case .low7: String(localized: "7-bit Random", bundle: .module)
        }
    }
}

package nonisolated struct NowhereConfiguration: Codable, Hashable, Sendable {
    package let key: String
    package let network: NowhereNetwork
    package let morph: Bool
    package let morphPrelude: NowhereMorphPrelude

    package init(
        key: String,
        network: NowhereNetwork = .tcp,
        morph: Bool = true,
        morphPrelude: NowhereMorphPrelude = .fade
    ) {
        self.key = key
        self.network = network
        self.morph = morph
        self.morphPrelude = morphPrelude
    }

    private enum CodingKeys: String, CodingKey {
        case key, network, morph, morphPrelude
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            key: try container.decode(String.self, forKey: .key),
            network: try container.decodeIfPresent(NowhereNetwork.self, forKey: .network) ?? .tcp,
            morph: try container.decodeIfPresent(Bool.self, forKey: .morph) ?? true,
            morphPrelude: try container.decodeIfPresent(NowhereMorphPrelude.self, forKey: .morphPrelude) ?? .fade
        )
    }

    package static func tlsConfiguration(for host: String) -> TLSConfiguration {
        TLSConfiguration(
            serverName: host,
            alpn: [NowhereProtocol.applicationProtocol],
            minVersion: .tls13,
            maxVersion: .tls13
        )
    }
}

package nonisolated struct NowhereRuntimeConfiguration: Hashable, Sendable {
    package let proxyHost: String
    package let connectHost: String
    package let proxyPort: UInt16
    package let key: String
    package let network: NowhereNetwork
    package let morph: Bool
    package let morphPrelude: NowhereMorphPrelude
    package let authKey: NowhereProtocol.AuthKey
    package let morphKeys: NowhereMorph.Keys?

    package init(
        proxyHost: String,
        connectHost: String,
        proxyPort: UInt16,
        configuration: NowhereConfiguration
    ) throws {
        guard proxyPort != 0 else {
            throw AnywhereError.proxy(.nowhere, .protocolViolation(detail: "Invalid Nowhere port"))
        }
        self.proxyHost = proxyHost
        self.connectHost = connectHost
        self.proxyPort = proxyPort
        key = configuration.key
        network = configuration.network
        morph = configuration.morph
        morphPrelude = configuration.morphPrelude
        authKey = NowhereProtocol.deriveAuthKey(sharedKey: configuration.key)
        morphKeys = configuration.morph ? NowhereMorph.deriveKeys(sharedKey: configuration.key) : nil
    }

    package var tlsConfiguration: TLSConfiguration {
        NowhereConfiguration.tlsConfiguration(for: proxyHost)
    }
}
