//
//  TunnelMessage.swift
//  Anywhere
//
//  Created by NodePassProject on 5/9/26.
//

import Foundation

package nonisolated enum TunnelMessage: Codable, Sendable {
    case testLatency(ProxyConfiguration)
    case fetchStats
    case resetStats
    case fetchLogs
    case fetchRequests
    case fetchActivity(TunnelActivityProtocol)
}

// MARK: - Active Configuration

package nonisolated enum ActiveConfiguration {
    package static func load() throws -> ProxyConfiguration? {
        guard let data = AWCore.getActiveConfigurationData() else { return nil }
        return try JSONDecoder().decode(ProxyConfiguration.self, from: data)
    }

    package static func store(_ configuration: ProxyConfiguration?) throws {
        AWCore.setActiveConfigurationData(try configuration.map { try JSONEncoder().encode($0) })
    }
}

// MARK: - Responses

package nonisolated struct RouteTrafficEntry: Codable, Sendable, Identifiable, Hashable {
    package var target: RouteTarget
    package var bytesIn: Int64
    package var bytesOut: Int64

    package init(target: RouteTarget, bytesIn: Int64, bytesOut: Int64) {
        self.target = target
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }

    package var id: String { target.storageKey }
    package var totalBytes: Int64 { bytesIn + bytesOut }
}

package nonisolated struct StatsResponse: Codable, Sendable {
    package var bytesIn: Int64
    package var bytesOut: Int64
    package var routes: [RouteTrafficEntry]
    package var tcpConnectionCount: Int
    package var udpConnectionCount: Int
    package var memoryBytes: UInt64
    package var wakeSeconds: TimeInterval
    package var sleepSeconds: TimeInterval
    package var dialMs: Int?
    package var handshakeMs: Int?
    package var avgDialMs: Int?
    package var avgHandshakeMs: Int?

    package init(
        bytesIn: Int64,
        bytesOut: Int64,
        routes: [RouteTrafficEntry] = [],
        tcpConnectionCount: Int = 0,
        udpConnectionCount: Int = 0,
        memoryBytes: UInt64 = 0,
        wakeSeconds: TimeInterval = 0,
        sleepSeconds: TimeInterval = 0,
        dialMs: Int? = nil,
        handshakeMs: Int? = nil,
        avgDialMs: Int? = nil,
        avgHandshakeMs: Int? = nil
    ) {
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.routes = routes
        self.tcpConnectionCount = tcpConnectionCount
        self.udpConnectionCount = udpConnectionCount
        self.memoryBytes = memoryBytes
        self.wakeSeconds = wakeSeconds
        self.sleepSeconds = sleepSeconds
        self.dialMs = dialMs
        self.handshakeMs = handshakeMs
        self.avgDialMs = avgDialMs
        self.avgHandshakeMs = avgHandshakeMs
    }
    
    package init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bytesIn = try c.decode(Int64.self, forKey: .bytesIn)
        bytesOut = try c.decode(Int64.self, forKey: .bytesOut)
        routes = try c.decodeIfPresent([RouteTrafficEntry].self, forKey: .routes) ?? []
        tcpConnectionCount = try c.decodeIfPresent(Int.self, forKey: .tcpConnectionCount) ?? 0
        udpConnectionCount = try c.decodeIfPresent(Int.self, forKey: .udpConnectionCount) ?? 0
        memoryBytes = try c.decodeIfPresent(UInt64.self, forKey: .memoryBytes) ?? 0
        wakeSeconds = try c.decodeIfPresent(TimeInterval.self, forKey: .wakeSeconds) ?? 0
        sleepSeconds = try c.decodeIfPresent(TimeInterval.self, forKey: .sleepSeconds) ?? 0
        dialMs = try c.decodeIfPresent(Int.self, forKey: .dialMs)
        handshakeMs = try c.decodeIfPresent(Int.self, forKey: .handshakeMs)
        avgDialMs = try c.decodeIfPresent(Int.self, forKey: .avgDialMs)
        avgHandshakeMs = try c.decodeIfPresent(Int.self, forKey: .avgHandshakeMs)
    }
}

package nonisolated struct LogsResponse: Codable, Sendable {
    package var logs: [TunnelLogEntry]

    package init(logs: [TunnelLogEntry]) {
        self.logs = logs
    }
}

package nonisolated struct RequestsResponse: Codable, Sendable {
    package var requests: [TunnelRequestEntry]

    package init(requests: [TunnelRequestEntry]) {
        self.requests = requests
    }
}

package nonisolated struct ActivityResponse: Codable, Sendable {
    package var entries: [TunnelActivityEntry]

    package init(entries: [TunnelActivityEntry]) {
        self.entries = entries
    }
}

package nonisolated struct LatencyTestResponse: Codable, Sendable {
    package enum Kind: String, Codable, Sendable {
        case success
        case failed
        case insecure
    }
    package var result: Kind
    package var ms: Int?

    package init(result: Kind, ms: Int? = nil) {
        self.result = result
        self.ms = ms
    }
}

nonisolated extension LatencyTestResponse {
    package init(_ result: LatencyResult) {
        switch result {
        case .success(let ms): self.init(result: .success, ms: ms)
        case .insecure: self.init(result: .insecure, ms: nil)
        case .failed, .testing: self.init(result: .failed, ms: nil)
        }
    }

    package var asLatencyResult: LatencyResult {
        switch result {
        case .success: return .measured(ms ?? 0)
        case .insecure: return .insecure
        case .failed: return .failed
        }
    }
}

// MARK: - Shared Types

package nonisolated struct TunnelLogEntry: Codable, Sendable, Hashable {
    package var id: UUID = UUID()
    package var timestamp: TimeInterval
    package var level: TunnelLogLevel
    package var message: String

    package init(id: UUID = UUID(), timestamp: TimeInterval, level: TunnelLogLevel, message: String) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.message = message
    }
}

package nonisolated enum TunnelLogLevel: String, Codable, Sendable, Hashable {
    case info
    case warning
    case error
}

package nonisolated struct TunnelRequestEntry: Codable, Sendable, Hashable {
    package var id: UUID = UUID()
    package var timestamp: TimeInterval
    package var process: TunnelRequestProcess? = nil
    package var `protocol`: TunnelRequestProtocol
    package var host: String
    package var port: UInt16
    package var routeTarget: RouteTarget
    package var ruleSetName: String? = nil
    package var defaultRouteTarget: RouteTarget? = nil

    package init(id: UUID = UUID(), timestamp: TimeInterval, process: TunnelRequestProcess? = nil, `protocol`: TunnelRequestProtocol, host: String, port: UInt16, routeTarget: RouteTarget, ruleSetName: String? = nil, defaultRouteTarget: RouteTarget? = nil) {
        self.id = id
        self.timestamp = timestamp
        self.process = process
        self.protocol = `protocol`
        self.host = host
        self.port = port
        self.routeTarget = routeTarget
        self.ruleSetName = ruleSetName
        self.defaultRouteTarget = defaultRouteTarget
    }
}

package nonisolated struct TunnelRequestProcess: Codable, Sendable, Hashable {
    package var pid: Int32
    package var path: String

    package init(pid: Int32, path: String) {
        self.pid = pid
        self.path = path
    }

    package var executableName: String {
        String(path[(path.lastIndex(of: "/").map(path.index(after:)) ?? path.startIndex)...])
    }

    package var applicationPath: String? {
        path.range(of: ".app/").map { String(path[..<$0.upperBound].dropLast()) }
    }

    package var applicationName: String? {
        applicationPath.map { path in
            String(path[(path.lastIndex(of: "/").map(path.index(after:)) ?? path.startIndex)...].dropLast(4))
        }
    }
}

package nonisolated enum TunnelRequestProtocol: String, Codable, Sendable, Hashable {
    case tcp
    case udp
    case unknown
}

package nonisolated struct TunnelActivityEntry: Codable, Sendable, Hashable {
    package var id: UUID
    package var host: String
    package var port: UInt16
    package var routeTarget: RouteTarget
    package var defaultRouteTarget: RouteTarget
    package var ruleSetName: String?
    package var state: TunnelActivityState
    package var startedAt: TimeInterval
    package var endedAt: TimeInterval?
    package var bytesIn: Int64
    package var bytesOut: Int64

    package init(id: UUID, host: String, port: UInt16, routeTarget: RouteTarget, defaultRouteTarget: RouteTarget, ruleSetName: String? = nil, state: TunnelActivityState, startedAt: TimeInterval, endedAt: TimeInterval? = nil, bytesIn: Int64, bytesOut: Int64) {
        self.id = id
        self.host = host
        self.port = port
        self.routeTarget = routeTarget
        self.defaultRouteTarget = defaultRouteTarget
        self.ruleSetName = ruleSetName
        self.state = state
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }
}

package nonisolated enum TunnelActivityState: String, Codable, Sendable, Hashable {
    case connecting
    case established
    case closed
}

package nonisolated enum TunnelActivityProtocol: String, Codable, Sendable, Hashable {
    case tcp
    case udp
}
