//
//  XHTTPProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

package nonisolated final class XHTTPProxyConnection: ProxyConnection {
    private let xhttpConnection: XHTTPConnection

    package init(xhttpConnection: XHTTPConnection) {
        self.xhttpConnection = xhttpConnection
    }

    package var isConnected: Bool {
        xhttpConnection.isConnected
    }

    package func sendRaw(_ data: Data) async throws {
        try await xhttpConnection.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        try await xhttpConnection.receive()
    }

    package func cancel() {
        xhttpConnection.cancel()
    }
}
