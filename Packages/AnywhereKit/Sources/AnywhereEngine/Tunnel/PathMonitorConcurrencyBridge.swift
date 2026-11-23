//
//  PathMonitorConcurrencyBridge.swift
//  Anywhere
//
//  Created by NodePassProject on 7/17/26.
//

import Network
import NetworkExtension
import Synchronization
import AnywhereCore

package nonisolated final class PathMonitorConcurrencyBridge: Sendable {
    package enum Event: Sendable {
        case path(Network.NWPath)
#if os(macOS)
        case wifiSSID(String?)
#endif
    }

    private let queue: DispatchQueue

    package init() {
        self.queue = DispatchQueue(label: "com.argsment.Anywhere.PathMonitorConcurrencyBridge")
    }

    package func events() -> AsyncStream<Event> {
        let queue = self.queue
        return AsyncStream(Event.self, bufferingPolicy: .unbounded) { continuation in
            let monitor = NWPathMonitor()
            let previous = Mutex<Network.NWPath?>(nil)
            monitor.pathUpdateHandler = { path in
                if path.status == .satisfied {
                    PathLedger.shared.abandonStranded()
                }
                let changed = previous.withLock { stored in
                    guard stored != path else { return false }
                    stored = path
                    return true
                }
                guard changed else { return }
                continuation.yield(.path(path))
            }
#if os(macOS)
            hostWiFi.withLock { $0.events = continuation }
            continuation.onTermination = { [weak self] _ in
                monitor.cancel()
                self?.hostWiFi.withLock { $0.events = nil }
            }
#else
            continuation.onTermination = { _ in monitor.cancel() }
#endif
            monitor.start(queue: queue)
        }
    }

#if os(iOS)
    package func currentWiFiSSID() async -> String? {
        await withCheckedContinuation { continuation in
            NEHotspotNetwork.fetchCurrent { network in
                continuation.resume(returning: network?.ssid)
            }
        }
    }
#elseif os(macOS)
    // MARK: - Host Wi-Fi

    private struct HostWiFi {
        var events: AsyncStream<Event>.Continuation?
        var query: (id: UInt64, continuation: CheckedContinuation<String?, Never>)?
        var lastQueryID: UInt64 = 0
    }

    private let hostWiFi = Mutex(HostWiFi())

    package func currentWiFiSSID() async -> String? {
        await withCheckedContinuation { continuation in
            let (id, superseded) = hostWiFi.withLock { state in
                let superseded = state.query?.continuation
                state.lastQueryID += 1
                state.query = (state.lastQueryID, continuation)
                return (state.lastQueryID, superseded)
            }
            superseded?.resume(returning: nil)
            WiFiNetworkRequest.post()
            Task {
                try? await Task.sleep(for: TunnelConstants.hostWiFiQueryTimeout)
                let expired = self.hostWiFi.withLock { state -> CheckedContinuation<String?, Never>? in
                    guard let query = state.query, query.id == id else { return nil }
                    state.query = nil
                    return query.continuation
                }
                expired?.resume(returning: nil)
            }
        }
    }

    package func reportWiFiSSID(_ ssid: String?) {
        let (query, events) = hostWiFi.withLock { state in
            defer { state.query = nil }
            return (state.query?.continuation, state.events)
        }
        if let query {
            query.resume(returning: ssid)
        } else {
            events?.yield(.wifiSSID(ssid))
        }
    }
#endif
}
