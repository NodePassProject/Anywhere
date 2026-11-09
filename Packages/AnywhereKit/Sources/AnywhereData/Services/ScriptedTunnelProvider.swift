//
//  ScriptedTunnelProvider.swift
//  Anywhere
//
//  Created by NodePassProject on 8/3/26.
//

#if DEBUG
import AnywhereCore
import Foundation
import NetworkExtension

@MainActor
package final class ScriptedTunnelProvider: TunnelProviding {
    package private(set) var status: NEVPNStatus
    private var continuations: [UUID: AsyncStream<NEVPNStatus>.Continuation] = [:]
    
    package var onMessage: ((Data) -> Data?)?
    
    package private(set) var startRequests: [TunnelStartRequest] = []
    package private(set) var stopCount = 0

    package init(initialStatus: NEVPNStatus = .disconnected) {
        status = initialStatus
    }

    package func prepare() async {}

    package func statusUpdates() -> AsyncStream<NEVPNStatus> {
        AsyncStream { continuation in
            let id = UUID()
            continuations[id] = continuation
            continuation.onTermination = { _ in
                Task { @MainActor in
                    self.continuations[id] = nil
                }
            }
        }
    }

    package func start(_ request: TunnelStartRequest) async throws {
        startRequests.append(request)
        send(status: .connecting)
        send(status: .connected)
    }

    package func stop(disablingAlwaysOn: Bool) async {
        stopCount += 1
        send(status: .disconnecting)
        send(status: .disconnected)
    }

    package func send(_ data: Data) async -> Data? {
        onMessage?(data)
    }
    
    package func send(status: NEVPNStatus) {
        self.status = status
        for continuation in continuations.values {
            continuation.yield(status)
        }
    }
}

extension AppContainer {
    package static func preview(tunnel: ScriptedTunnelProvider = ScriptedTunnelProvider()) -> AppContainer {
        let container = AppContainer(syncStore: .ephemeral(), tunnelProvider: tunnel)
        container.start()
        return container
    }
}
#endif
