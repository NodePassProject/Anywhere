//
//  TunneledTransport.swift
//  Anywhere
//
//  Created by NodePassProject on 3/8/26.
//

import Foundation

package nonisolated final class TunneledTransport: ByteTransport, Sendable {
    private let tunnel: ProxyConnection

    package init(tunnel: ProxyConnection) {
        self.tunnel = tunnel
    }

    package var isReady: Bool { tunnel.isConnected }

    package func send(_ data: Data) async throws {
        try await tunnel.sendRaw(data)
    }

    package func receive() async throws -> TransportChunk {
        if let data = try await tunnel.receiveRaw(), !data.isEmpty {
            return .bytes(data)
        }
        return .end
    }

    package func cancel() {
        tunnel.cancel()
    }
}
