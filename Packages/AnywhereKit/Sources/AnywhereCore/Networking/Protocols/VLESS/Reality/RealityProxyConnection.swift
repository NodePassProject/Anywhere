//
//  RealityProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

package nonisolated final class RealityProxyConnection: ProxyConnection {
    private let realityConnection: TLSRecordConnection

    package init(realityConnection: TLSRecordConnection) {
        self.realityConnection = realityConnection
    }

    package var outerTLSVersion: TLSVersion? { .tls13 }

    package var isConnected: Bool {
        realityConnection.connection?.isReady ?? false
    }

    package func sendRaw(_ data: Data) async throws {
        try await realityConnection.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        do {
            return try await realityConnection.receive()
        } catch AnywhereError.tls(.record(.authenticationFailed)) {
            throw AnywhereError.tls(.reality(.decryptionFailed))
        }
    }

    package func cancel() {
        realityConnection.cancel()
    }

    // MARK: - Vision direct (unencrypted) passthroughs

    package func receiveDirectRaw() async throws -> Data? {
        try await realityConnection.receiveRaw()
    }

    package func sendDirectRaw(_ data: Data) async throws {
        try await realityConnection.sendRaw(data)
    }
}
