//
//  TLSProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

package nonisolated final class TLSProxyConnection: ProxyConnection {
    private let tlsConnection: TLSRecordConnection

    package init(tlsConnection: TLSRecordConnection) {
        self.tlsConnection = tlsConnection
    }

    package var outerTLSVersion: TLSVersion? { TLSVersion(rawValue: tlsConnection.tlsVersion) }

    package var isConnected: Bool {
        tlsConnection.connection?.isReady ?? false
    }

    package func sendRaw(_ data: Data) async throws {
        try await tlsConnection.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        try await tlsConnection.receive()
    }

    package func cancel() {
        tlsConnection.cancel()
    }

    // MARK: - Vision direct (unencrypted) passthroughs

    // Bypass the record crypto for Vision direct-copy mode, over `tlsConnection`'s async raw surface.

    package func receiveDirectRaw() async throws -> Data? {
        try await tlsConnection.receiveRaw()
    }

    package func sendDirectRaw(_ data: Data) async throws {
        try await tlsConnection.sendRaw(data)
    }
}
