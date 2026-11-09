//
//  VLESSVisionUDPMultiplexerPool.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization

package nonisolated final class VLESSVisionUDPMultiplexerPool: Sendable {
    package let configuration: ProxyConfiguration
    private let multiplexers = Mutex<[VLESSVisionUDPMultiplexer]>([])

    package init(configuration: ProxyConfiguration) {
        self.configuration = configuration
    }
    
    package func acquireStream(
        network: VLESSVisionUDPNetwork,
        host: String,
        port: UInt16,
        globalID: Data?
    ) async throws -> VLESSVisionUDPStream {
        guard host.utf8.count <= 255 else {
            throw AnywhereError.proxy(.vless, .protocolViolation(detail: "destination host exceeds 255 bytes"))
        }
        let multiplexer: VLESSVisionUDPMultiplexer = multiplexers.withLock { multiplexers in
            multiplexers.removeAll { $0.isClosed }
            
            if globalID == nil, let reusable = multiplexers.first(where: { !$0.isFull }) {
                return reusable
            }
            
            let created = VLESSVisionUDPMultiplexer(
                configuration: configuration,
                reservedForXUDP: globalID != nil,
                onClose: { [weak self] multiplexer in
                    self?.multiplexers.withLock { $0.removeAll { $0 === multiplexer } }
                }
            )
            multiplexers.append(created)
            return created
        }

        return try await multiplexer.openStream(network: network, host: host, port: port, globalID: globalID)
    }

    package func closeAll() {
        let all = multiplexers.withLock { multiplexers -> [VLESSVisionUDPMultiplexer] in
            let snapshot = multiplexers
            multiplexers.removeAll()
            return snapshot
        }
        for multiplexer in all {
            multiplexer.close()
        }
    }
}

// MARK: - UDPMultiplexerPool

nonisolated extension VLESSVisionUDPMultiplexerPool: UDPMultiplexerPool {
    package func acquireUDPStream(
        host: String,
        port: UInt16,
        sourceAddress: String
    ) async throws -> any UDPMultiplexerStream {
        try await acquireStream(
            network: .udp,
            host: host,
            port: port,
            globalID: VLESSVisionUDPGlobalID.generateGlobalID(sourceAddress: sourceAddress)
        )
    }
}

// MARK: - Configuration hook

nonisolated extension ProxyConfiguration {
    package func makeUDPMultiplexerPool() -> (any UDPMultiplexerPool)? {
        guard case .vless = outbound else { return nil }
        return VLESSVisionUDPMultiplexerPool(configuration: self)
    }
}
