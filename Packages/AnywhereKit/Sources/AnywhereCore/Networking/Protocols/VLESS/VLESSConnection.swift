//
//  VLESSConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 4/13/26.
//

import Foundation
import Synchronization

package nonisolated final class VLESSConnection: ProxyConnection {

    private let inner: ProxyConnection

    private struct HeaderState {
        var responseHeaderReceived = false
        var pendingResponseBuffer = Data()
    }

    private let headerState = Mutex(HeaderState())

    package init(inner: ProxyConnection) {
        self.inner = inner
    }

    package var isConnected: Bool { inner.isConnected }
    package var outerTLSVersion: TLSVersion? { inner.outerTLSVersion }

    // MARK: - Handshake

    package func sendHandshake(requestHeader: Data, initialData: Data?) async throws {
        var payload = requestHeader
        if let initialData, !initialData.isEmpty {
            payload.append(initialData)
        }
        try await inner.sendRaw(payload)
    }

    // MARK: - Send (passthrough)

    package func sendRaw(_ data: Data) async throws {
        try await inner.sendRaw(data)
    }

    // MARK: - Receive (strip VLESS response header on first bytes)

    package func receiveRaw() async throws -> Data? {
        while true {
            let received = try await inner.receiveRaw()
            guard let data = received, !data.isEmpty else {
                // EOF (nil) or an empty chunk passes through unchanged.
                return received
            }
            switch processResponseHeader(data: data) {
            case .deliver(let output):
                return output
            case .needMore:
                continue
            }
        }
    }

    private enum HeaderResult {
        case deliver(Data)
        case needMore
    }

    private func processResponseHeader(data: Data) -> HeaderResult {
        var output: Data?
        var shouldReceiveMore = false

        headerState.withLock { state in
            if state.responseHeaderReceived {
                output = data
            } else {
                state.pendingResponseBuffer.append(data)
                let buffer = state.pendingResponseBuffer
                if buffer.count < 2 {
                    shouldReceiveMore = true
                } else if buffer[buffer.startIndex] != VLESSProtocol.version {
                    state.responseHeaderReceived = true
                    output = buffer
                    state.pendingResponseBuffer.removeAll(keepingCapacity: true)
                } else {
                    let addonsLength = Int(buffer[buffer.index(buffer.startIndex, offsetBy: 1)])
                    let headerLength = 2 + addonsLength
                    if buffer.count < headerLength {
                        shouldReceiveMore = true
                    } else {
                        state.responseHeaderReceived = true
                        if buffer.count > headerLength {
                            output = Data(buffer.suffix(from: headerLength))
                        } else {
                            shouldReceiveMore = true
                        }
                        state.pendingResponseBuffer.removeAll(keepingCapacity: true)
                    }
                }
            }
        }

        if let output {
            return .deliver(output)
        } else if shouldReceiveMore {
            return .needMore
        } else {
            return .deliver(data)
        }
    }

    // MARK: - Direct (Vision bypass) passthroughs

    package func receiveDirectRaw() async throws -> Data? {
        try await inner.receiveDirectRaw()
    }

    package func sendDirectRaw(_ data: Data) async throws {
        try await inner.sendDirectRaw(data)
    }

    // MARK: - Cancel

    package func cancel() {
        inner.cancel()
    }
}
