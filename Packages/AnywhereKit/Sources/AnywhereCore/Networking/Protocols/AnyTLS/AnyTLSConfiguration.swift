//
//  AnyTLSConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 9/13/26.
//

import Foundation

package nonisolated struct AnyTLSConfiguration: Hashable, Sendable {
    package static let defaultIdleCheckInterval = 30
    package static let defaultIdleTimeout = 30
    package static let defaultMinIdleSession = 0

    package let password: String
    
    package let idleCheckInterval: Int
    package let idleTimeout: Int
    package let minIdleSession: Int
    
    package let securityLayer: GenericSecurityLayer

    package init(
        password: String,
        idleCheckInterval: Int = Self.defaultIdleCheckInterval,
        idleTimeout: Int = Self.defaultIdleTimeout,
        minIdleSession: Int = Self.defaultMinIdleSession,
        securityLayer: GenericSecurityLayer
    ) {
        self.password = password
        self.idleCheckInterval = idleCheckInterval
        self.idleTimeout = idleTimeout
        self.minIdleSession = minIdleSession
        self.securityLayer = securityLayer
    }
    
    package init(
        password: String,
        securityLayer: GenericSecurityLayer,
        inheritingTuningFrom base: AnyTLSConfiguration?
    ) {
        self.init(
            password: password,
            idleCheckInterval: base?.idleCheckInterval ?? Self.defaultIdleCheckInterval,
            idleTimeout: base?.idleTimeout ?? Self.defaultIdleTimeout,
            minIdleSession: base?.minIdleSession ?? Self.defaultMinIdleSession,
            securityLayer: securityLayer
        )
    }

    package var tlsConfiguration: TLSConfiguration? { securityLayer.tlsConfiguration }
}

nonisolated extension AnyTLSConfiguration: Codable {
    private enum CodingKeys: String, CodingKey {
        case password, idleCheckInterval, idleTimeout, minIdleSession, security
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            password: try container.decode(String.self, forKey: .password),
            idleCheckInterval: try container.decodeIfPresent(Int.self, forKey: .idleCheckInterval) ?? Self.defaultIdleCheckInterval,
            idleTimeout: try container.decodeIfPresent(Int.self, forKey: .idleTimeout) ?? Self.defaultIdleTimeout,
            minIdleSession: try container.decodeIfPresent(Int.self, forKey: .minIdleSession) ?? Self.defaultMinIdleSession,
            securityLayer: try container.decode(GenericSecurityLayer.self, forKey: .security)
        )
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(password, forKey: .password)
        try container.encode(idleCheckInterval, forKey: .idleCheckInterval)
        try container.encode(idleTimeout, forKey: .idleTimeout)
        try container.encode(minIdleSession, forKey: .minIdleSession)
        try container.encode(securityLayer, forKey: .security)
    }
}
