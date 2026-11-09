//
//  ConnectionStats.swift
//  Anywhere
//
//  Created by NodePassProject on 3/29/26.
//

import Foundation
import NetworkExtension
import Observation
import AnywhereCore

@MainActor
@Observable
package class ConnectionStats {
    package private(set) var bytesIn: Int64 = 0
    package private(set) var bytesOut: Int64 = 0
    
    package private(set) var routes: [RouteTrafficEntry] = []
    
    package private(set) var tcpConnectionCount: Int = 0
    package private(set) var udpConnectionCount: Int = 0
    
    package private(set) var memoryBytes: UInt64 = 0
    
    package private(set) var wakeSeconds: TimeInterval = 0
    package private(set) var sleepSeconds: TimeInterval = 0
    
    package private(set) var dialMs: Int?
    package private(set) var handshakeMs: Int?
    
    package private(set) var avgDialMs: Int?
    package private(set) var avgHandshakeMs: Int?
    
    package private(set) var uploadBytesPerSecond: Int64?
    package private(set) var downloadBytesPerSecond: Int64?

    @ObservationIgnored private var statsTask: Task<Void, Never>?
    @ObservationIgnored private var send: (@Sendable (Data) async -> Data?)?
    @ObservationIgnored private var lastRateSample: (bytesIn: Int64, bytesOut: Int64, at: ContinuousClock.Instant)?
    @ObservationIgnored private var generation: UInt64 = 0
    
    package func startPolling(send: @escaping @Sendable (Data) async -> Data?) {
        self.send = send
        guard statsTask == nil else { return }
        statsTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1), precision: .relaxed)
                guard let self, !Task.isCancelled else { break }
                await self.pollStats()
            }
        }
    }

    package func stopPolling() {
        statsTask?.cancel()
        statsTask = nil
        send = nil
        lastRateSample = nil
    }

    package func reset() {
        generation &+= 1
        bytesIn = 0
        bytesOut = 0
        routes = []
        tcpConnectionCount = 0
        udpConnectionCount = 0
        memoryBytes = 0
        wakeSeconds = 0
        sleepSeconds = 0
        dialMs = nil
        handshakeMs = nil
        avgDialMs = nil
        avgHandshakeMs = nil
        uploadBytesPerSecond = nil
        downloadBytesPerSecond = nil
        lastRateSample = nil
    }
    
    package func resetStats() async {
        reset()
        guard let send,
              let data = try? JSONEncoder().encode(TunnelMessage.resetStats) else { return }

        let generation = self.generation
        let response = await send(data)

        guard generation == self.generation else { return }

        guard let response,
              let stats = try? JSONDecoder().decode(StatsResponse.self, from: response) else { return }
        apply(stats)
    }

    private func pollStats() async {
        guard let send else { return }
        guard let data = try? JSONEncoder().encode(TunnelMessage.fetchStats) else { return }

        let generation = self.generation
        let response = await send(data)

        guard !Task.isCancelled, generation == self.generation else { return }

        guard let response,
              let stats = try? JSONDecoder().decode(StatsResponse.self, from: response) else { return }
        apply(stats)
    }

    private func apply(_ stats: StatsResponse) {
        updateRates(bytesIn: stats.bytesIn, bytesOut: stats.bytesOut)
        self.bytesIn = stats.bytesIn
        self.bytesOut = stats.bytesOut
        self.routes = stats.routes
        self.tcpConnectionCount = stats.tcpConnectionCount
        self.udpConnectionCount = stats.udpConnectionCount
        self.memoryBytes = stats.memoryBytes
        self.wakeSeconds = stats.wakeSeconds
        self.sleepSeconds = stats.sleepSeconds
        self.dialMs = stats.dialMs
        self.handshakeMs = stats.handshakeMs
        self.avgDialMs = stats.avgDialMs
        self.avgHandshakeMs = stats.avgHandshakeMs
    }

    private func updateRates(bytesIn: Int64, bytesOut: Int64) {
        let now = ContinuousClock.now
        defer { lastRateSample = (bytesIn, bytesOut, now) }
        // A backwards counter means the tunnel restarted; rebaseline silently.
        guard let last = lastRateSample,
              bytesIn >= last.bytesIn, bytesOut >= last.bytesOut else {
            uploadBytesPerSecond = nil
            downloadBytesPerSecond = nil
            return
        }
        let elapsed = last.at.duration(to: now)
        let seconds = Double(elapsed.components.seconds)
            + Double(elapsed.components.attoseconds) / 1e18
        guard seconds > 0 else { return }
        downloadBytesPerSecond = Int64(Double(bytesIn - last.bytesIn) / seconds)
        uploadBytesPerSecond = Int64(Double(bytesOut - last.bytesOut) / seconds)
    }
}

#if DEBUG
extension ConnectionStats {
    package static func previewSeeded() -> ConnectionStats {
        let model = ConnectionStats()
        model.routes = [
            RouteTrafficEntry(target: .proxy(UUID()), bytesIn: 1_600_000_000, bytesOut: 280_000_000),
            RouteTrafficEntry(target: .direct, bytesIn: 240_000_000, bytesOut: 40_000_000),
        ]
        model.bytesIn = model.routes.reduce(0) { $0 + $1.bytesIn }
        model.bytesOut = model.routes.reduce(0) { $0 + $1.bytesOut }
        model.tcpConnectionCount = 5
        model.udpConnectionCount = 64
        model.memoryBytes = 31_000_000
        model.wakeSeconds = 3 * 3600 + 24 * 60
        model.sleepSeconds = 47 * 60
        model.dialMs = 62
        model.handshakeMs = 200
        model.avgDialMs = 50
        model.avgHandshakeMs = 150
        model.uploadBytesPerSecond = 1_200_000
        model.downloadBytesPerSecond = 5_100_000
        return model
    }
}
#endif
