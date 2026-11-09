//
//  DirectProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 7/15/26.
//

import Foundation

package nonisolated final class DirectProxyConnection: ProxyConnection, Sendable {

    private let transport: any ByteTransport

    package init(transport: any ByteTransport) {
        self.transport = transport
    }

    package var isConnected: Bool { transport.isReady }

    package func sendRaw(_ data: Data) async throws {
        try await transport.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        switch try await transport.receive() {
        case .bytes(let data): return data
        case .end: return nil
        }
    }

    package func cancel() {
        transport.cancel()
    }
}
