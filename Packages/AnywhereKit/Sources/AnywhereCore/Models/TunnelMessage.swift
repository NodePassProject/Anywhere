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
    case fetchRemoteDevices
    case removeRemoteDevice(String)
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

package nonisolated struct RemoteDevicesResponse: Codable, Sendable {
    package var devices: [TunnelRemoteDevice]

    package init(devices: [TunnelRemoteDevice]) {
        self.devices = devices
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
    package var scope: String?
    package var subject: String?
    package var message: String
    package var cause: String?
    package var requestID: UUID?

    package init(
        id: UUID = UUID(),
        timestamp: TimeInterval,
        level: TunnelLogLevel,
        scope: String? = nil,
        subject: String? = nil,
        message: String,
        cause: String? = nil,
        requestID: UUID? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.scope = scope
        self.subject = subject
        self.message = message
        self.cause = cause
        self.requestID = requestID
    }

    package init(timestamp: TimeInterval, event: LogEvent) {
        let level: TunnelLogLevel = switch event.level {
        case .debug, .info: .info
        case .warning: .warning
        case .error: .error
        }
        self.init(
            timestamp: timestamp,
            level: level,
            scope: event.scope.rawValue,
            subject: event.subject,
            message: event.message ?? "",
            cause: event.cause,
            requestID: event.request
        )
    }

    package var line: String {
        LogEvent.line(scope: scope, subject: subject, message: message, cause: cause)
    }

    package func isRepeat(of other: TunnelLogEntry) -> Bool {
        level == other.level && scope == other.scope && subject == other.subject
            && message == other.message && cause == other.cause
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
    package var device: String? = nil
    package var `protocol`: TunnelRequestProtocol
    package var host: String
    package var port: UInt16
    package var routeTarget: RouteTarget
    package var ruleSetName: String? = nil
    package var defaultRouteTarget: RouteTarget? = nil
    package var state: TunnelRequestState = .closed
    package var endedAt: TimeInterval? = nil
    package var bytesIn: Int64 = 0
    package var bytesOut: Int64 = 0
    package var closeReason: TunnelRequestCloseReason? = nil
    package var closeDetail: String? = nil

    package init(
        id: UUID = UUID(),
        timestamp: TimeInterval,
        process: TunnelRequestProcess? = nil,
        device: String? = nil,
        `protocol`: TunnelRequestProtocol,
        host: String,
        port: UInt16,
        routeTarget: RouteTarget,
        ruleSetName: String? = nil,
        defaultRouteTarget: RouteTarget? = nil,
        state: TunnelRequestState = .closed,
        endedAt: TimeInterval? = nil,
        bytesIn: Int64 = 0,
        bytesOut: Int64 = 0,
        closeReason: TunnelRequestCloseReason? = nil,
        closeDetail: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.process = process
        self.device = device
        self.protocol = `protocol`
        self.host = host
        self.port = port
        self.routeTarget = routeTarget
        self.ruleSetName = ruleSetName
        self.defaultRouteTarget = defaultRouteTarget
        self.state = state
        self.endedAt = endedAt
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.closeReason = closeReason
        self.closeDetail = closeDetail
    }

    package init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        timestamp = try c.decode(TimeInterval.self, forKey: .timestamp)
        process = try c.decodeIfPresent(TunnelRequestProcess.self, forKey: .process)
        device = try c.decodeIfPresent(String.self, forKey: .device)
        `protocol` = try c.decode(TunnelRequestProtocol.self, forKey: .protocol)
        host = try c.decode(String.self, forKey: .host)
        port = try c.decode(UInt16.self, forKey: .port)
        routeTarget = try c.decode(RouteTarget.self, forKey: .routeTarget)
        ruleSetName = try c.decodeIfPresent(String.self, forKey: .ruleSetName)
        defaultRouteTarget = try c.decodeIfPresent(RouteTarget.self, forKey: .defaultRouteTarget)
        state = try c.decodeIfPresent(TunnelRequestState.self, forKey: .state) ?? .closed
        endedAt = try c.decodeIfPresent(TimeInterval.self, forKey: .endedAt)
        bytesIn = try c.decodeIfPresent(Int64.self, forKey: .bytesIn) ?? 0
        bytesOut = try c.decodeIfPresent(Int64.self, forKey: .bytesOut) ?? 0
        closeReason = (try? c.decodeIfPresent(TunnelRequestCloseReason.self, forKey: .closeReason)) ?? nil
        closeDetail = try c.decodeIfPresent(String.self, forKey: .closeDetail)
    }
}

package nonisolated enum TunnelRequestState: String, Codable, Sendable, Hashable {
    case connecting
    case established
    case closed
}

package nonisolated enum TunnelRequestCloseReason: String, Codable, Sendable, Hashable {
    case failed
    case idleTimeout
    case pressure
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

package nonisolated struct TunnelRemoteDevice: Codable, Sendable, Hashable, Identifiable {
    package var address: String
    package var hardwareAddress: String?
    package var connectionCount: Int
    package var bytesIn: Int64
    package var bytesOut: Int64
    package var firstSeen: TimeInterval
    package var lastActive: TimeInterval

    package init(
        address: String,
        hardwareAddress: String? = nil,
        connectionCount: Int,
        bytesIn: Int64,
        bytesOut: Int64,
        firstSeen: TimeInterval,
        lastActive: TimeInterval
    ) {
        self.address = address
        self.hardwareAddress = hardwareAddress
        self.connectionCount = connectionCount
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.firstSeen = firstSeen
        self.lastActive = lastActive
    }

    package var id: String { address }
}

package nonisolated enum TunnelRequestProtocol: String, Codable, Sendable, Hashable {
    case tcp
    case udp
    case unknown
}
