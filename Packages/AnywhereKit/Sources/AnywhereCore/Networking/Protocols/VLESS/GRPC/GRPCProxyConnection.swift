//
//  GRPCProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 4/23/26.
//

import Foundation

package nonisolated final class GRPCProxyConnection: ProxyConnection {
    private let grpcConnection: GRPCConnection

    package init(grpcConnection: GRPCConnection) {
        self.grpcConnection = grpcConnection
    }

    package var isConnected: Bool {
        grpcConnection.isConnected
    }

    package func sendRaw(_ data: Data) async throws {
        try await grpcConnection.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        try await grpcConnection.receive()
    }

    package func cancel() {
        grpcConnection.cancel()
    }
}
