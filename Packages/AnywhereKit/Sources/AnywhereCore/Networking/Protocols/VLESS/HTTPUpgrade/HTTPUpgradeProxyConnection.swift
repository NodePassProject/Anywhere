//
//  HTTPUpgradeProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

package nonisolated final class HTTPUpgradeProxyConnection: ProxyConnection {
    private let huConnection: HTTPUpgradeConnection

    package init(huConnection: HTTPUpgradeConnection) {
        self.huConnection = huConnection
    }

    package var isConnected: Bool {
        huConnection.isConnected
    }

    package func sendRaw(_ data: Data) async throws {
        try await huConnection.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        try await huConnection.receive()
    }

    package func cancel() {
        huConnection.cancel()
    }
}
