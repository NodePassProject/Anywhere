//
//  ProxyRequest.swift
//  Anywhere
//
//  Created by NodePassProject on 9/12/26.
//

import Foundation

// MARK: - ProxyNetwork

package nonisolated enum ProxyNetwork: Sendable, CustomStringConvertible {
    case tcp
    case udp

    package var description: String {
        switch self {
        case .tcp: "TCP"
        case .udp: "UDP"
        }
    }
}

// MARK: - ProxyRequest

package nonisolated struct ProxyRequest: Sendable {
    package var network: ProxyNetwork
    package var host: String
    package var port: UInt16
    package var initialData: Data?
    package var isMultiplexerCarrier: Bool

    package init(
        network: ProxyNetwork,
        host: String,
        port: UInt16,
        initialData: Data? = nil,
        isMultiplexerCarrier: Bool = false
    ) {
        self.network = network
        self.host = host
        self.port = port
        self.initialData = initialData
        self.isMultiplexerCarrier = isMultiplexerCarrier
    }

    package static func tcp(_ host: String, port: UInt16, initialData: Data? = nil) -> ProxyRequest {
        ProxyRequest(network: .tcp, host: host, port: port, initialData: initialData)
    }

    package static func udp(_ host: String, port: UInt16) -> ProxyRequest {
        ProxyRequest(network: .udp, host: host, port: port)
    }
}
