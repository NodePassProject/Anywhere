//
//  WebSocketProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

package nonisolated final class WebSocketProxyConnection: ProxyConnection {
    private let wsConnection: WebSocketConnection

    package init(wsConnection: WebSocketConnection) {
        self.wsConnection = wsConnection
    }

    package var isConnected: Bool {
        wsConnection.isConnected
    }

    package func sendRaw(_ data: Data) async throws {
        try await wsConnection.send(data)
    }

    package func receiveRaw() async throws -> Data? {
        try await wsConnection.receive()
    }

    package func cancel() {
        wsConnection.cancel()
    }
}
