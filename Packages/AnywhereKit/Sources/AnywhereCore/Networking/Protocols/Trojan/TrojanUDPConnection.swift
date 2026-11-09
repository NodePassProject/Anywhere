//
//  TrojanUDPConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 4/22/26.
//

import Foundation
import Synchronization

package nonisolated final class TrojanUDPConnection: ProxyConnection {
    private let inner: ProxyConnection
    private let destinationHost: String
    private let destinationPort: UInt16

    private let pendingHeader: Mutex<Data?>
    private let receiveBuffer = Mutex(Data())

    package init(inner: ProxyConnection, password: String, destinationHost: String, destinationPort: UInt16) {
        self.inner = inner
        let passwordKey = TrojanProtocol.passwordKey(password)
        self.destinationHost = destinationHost
        self.destinationPort = destinationPort
        self.pendingHeader = Mutex(TrojanProtocol.buildRequestHeader(
            passwordKey: passwordKey,
            command: TrojanProtocol.commandUDP,
            host: destinationHost,
            port: destinationPort
        ))
    }

    package var isConnected: Bool { inner.isConnected }
    package var outerTLSVersion: TLSVersion? { inner.outerTLSVersion }
    package var deliversDatagrams: Bool { true }

    package func sendRaw(_ data: Data) async throws {
        guard data.count <= TrojanProtocol.maxUDPPayloadLength else {
            throw AnywhereError.proxy(.trojan, .packetTooLarge)
        }
        let header = consumeHeader()
        let packet = TrojanProtocol.encodeUDPPacket(host: destinationHost, port: destinationPort, payload: data)
        try await inner.sendRaw(header.map { $0 + packet } ?? packet)
    }

    private func consumeHeader() -> Data? {
        pendingHeader.withLock { header in
            defer { header = nil }
            return header
        }
    }

    package func receiveRaw() async throws -> Data? {
        try await nextPacket()
    }

    package func cancel() {
        inner.cancel()
    }

    // MARK: - Framing

    private func nextPacket() async throws -> Data? {
        while true {
            let parsed: Data? = try receiveBuffer.withLock { buffer in
                guard let parsed = try TrojanProtocol.tryDecodeUDPPacket(buffer: buffer) else { return nil }
                buffer = parsed.consumed == buffer.count ? Data() : Data(buffer.dropFirst(parsed.consumed))
                return parsed.payload
            }
            if let parsed {
                return parsed
            }

            guard let data = try await inner.receiveRaw(), !data.isEmpty else {
                return nil
            }
            receiveBuffer.withLock { $0.append(data) }
        }
    }
}
