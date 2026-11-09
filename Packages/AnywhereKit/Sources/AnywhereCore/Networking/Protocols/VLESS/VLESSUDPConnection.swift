//
//  VLESSUDPConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 4/13/26.
//

import Foundation
import Synchronization

package nonisolated final class VLESSUDPConnection: ProxyConnection, UDPFramingCapable {

    private let inner: ProxyConnection

    package let udpState = Mutex(UDPFramingState())

    private let sendChain = SerialSender()

    package init(inner: ProxyConnection) {
        self.inner = inner
    }

    package var isConnected: Bool { inner.isConnected }
    package var outerTLSVersion: TLSVersion? { inner.outerTLSVersion }
    package var deliversDatagrams: Bool { true }

    // MARK: - Send

    package func sendRaw(_ data: Data) async throws {
        guard let frame = frameUDPPacket(data) else { throw AnywhereError.proxy(.vless, .packetTooLarge) }
        let inner = self.inner
        try await sendChain.run { try await inner.sendRaw(frame) }
    }

    // MARK: - Receive

    package func receiveRaw() async throws -> Data? {
        if let packet = udpState.withLock({ extractUDPPacket(from: &$0) }) {
            return packet
        }
        while true {
            guard let data = try await inner.receiveRaw() else { return nil }
            let packet = udpState.withLock { state -> Data? in
                state.buffer.append(data)
                return extractUDPPacket(from: &state)
            }
            if let packet { return packet }
        }
    }

    // MARK: - Cancel

    package func cancel() {
        udpState.withLock { clearUDPBuffer(&$0) }
        sendChain.cancel()
        inner.cancel()
    }
}
