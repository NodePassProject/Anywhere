//
//  ByteTransportAdapters.swift
//  Anywhere
//
//  Created by NodePassProject on 7/17/26.
//

import Foundation

package nonisolated final class TLSByteTransport: ByteTransport, Sendable {
    private let tls: TLSRecordConnection

    package init(_ tls: TLSRecordConnection) {
        self.tls = tls
    }

    package var isReady: Bool { true }

    package func send(_ data: Data) async throws {
        try await tls.send(data)
    }

    package func receive() async throws -> TransportChunk {
        if let data = try await tls.receive(), !data.isEmpty {
            return .bytes(data)
        }
        return .end
    }

    package func cancel() {
        tls.cancel()
    }
}

package nonisolated final class NullByteTransport: ByteTransport, Sendable {
    package var isReady: Bool { true }
    package func send(_ data: Data) async throws {}
    package func receive() async throws -> TransportChunk { .end }
    package func cancel() {}
}

package nonisolated final class NonCancelingByteTransport: ByteTransport, Sendable {
    private let inner: any ByteTransport

    package init(_ inner: any ByteTransport) {
        self.inner = inner
    }

    package var isReady: Bool { inner.isReady }
    package func send(_ data: Data) async throws { try await inner.send(data) }
    package func receive() async throws -> TransportChunk { try await inner.receive() }
    package func cancel() {}
}
