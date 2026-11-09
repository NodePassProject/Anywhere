//
//  TrojanConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 4/22/26.
//

import Foundation
import Synchronization

package nonisolated final class TrojanConnection: ProxyConnection {
    private let inner: ProxyConnection
    private let pendingHeader: Mutex<Data?>

    package init(inner: ProxyConnection, password: String, destinationHost: String, destinationPort: UInt16) {
        self.inner = inner
        self.pendingHeader = Mutex(TrojanProtocol.buildRequestHeader(
            passwordKey: TrojanProtocol.passwordKey(password),
            command: TrojanProtocol.commandTCP,
            host: destinationHost,
            port: destinationPort
        ))
    }

    package var isConnected: Bool { inner.isConnected }
    package var outerTLSVersion: TLSVersion? { inner.outerTLSVersion }

    package func sendRaw(_ data: Data) async throws {
        let header = consumeHeader()
        try await inner.sendRaw(header.map { $0 + data } ?? data)
    }

    package func receiveRaw() async throws -> Data? {
        try await inner.receiveRaw()
    }

    package func cancel() {
        inner.cancel()
    }

    private func consumeHeader() -> Data? {
        pendingHeader.withLock { header in
            defer { header = nil }
            return header
        }
    }
}
