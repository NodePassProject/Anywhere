//
//  AnywhereLogger.swift
//  Anywhere
//
//  Created by NodePassProject on 4/8/26.
//

import os.log
import Foundation
import Synchronization

package nonisolated struct LogScope: RawRepresentable, Hashable, Sendable {
    package let rawValue: String

    package init(rawValue: String) {
        self.rawValue = rawValue
    }

    package static let anyTLS = LogScope(rawValue: "AnyTLS")
    package static let awCore = LogScope(rawValue: "AWCore")
    package static let certificate = LogScope(rawValue: "Certificate")
    package static let diagnostics = LogScope(rawValue: "Diagnostics")
    package static let dns = LogScope(rawValue: "DNS")
    package static let gateway = LogScope(rawValue: "Gateway")
    package static let ipc = LogScope(rawValue: "IPC")
    package static let latency = LogScope(rawValue: "Latency")
    package static let mitm = LogScope(rawValue: "MITM")
    package static let parse = LogScope(rawValue: "Parse")
    package static let quic = LogScope(rawValue: "QUIC")
    package static let quicTLS = LogScope(rawValue: "QUIC-TLS")
    package static let reality = LogScope(rawValue: "Reality")
    package static let routing = LogScope(rawValue: "Routing")
    package static let script = LogScope(rawValue: "Script")
    package static let settings = LogScope(rawValue: "Settings")
    package static let store = LogScope(rawValue: "Store")
    package static let sudoku = LogScope(rawValue: "Sudoku")
    package static let sync = LogScope(rawValue: "Sync")
    package static let systemExtension = LogScope(rawValue: "SystemExtension")
    package static let tcp = LogScope(rawValue: "TCP")
    package static let tls = LogScope(rawValue: "TLS")
    package static let transport = LogScope(rawValue: "Transport")
    package static let tunnel = LogScope(rawValue: "Tunnel")
    package static let tunnelStack = LogScope(rawValue: "TunnelStack")
    package static let udp = LogScope(rawValue: "UDP")
    package static let update = LogScope(rawValue: "Update")
    package static let vpn = LogScope(rawValue: "VPN")
    package static let wifi = LogScope(rawValue: "WiFi")
}

package nonisolated struct LogEvent: Sendable {
    package var level: AnywhereLogger.Level
    package var scope: LogScope
    package var subject: String?
    package var message: String?
    package var cause: String?
    package var request: UUID?

    package var line: String {
        Self.line(scope: scope.rawValue, subject: subject, message: message, cause: cause)
    }

    package static func line(scope: String?, subject: String?, message: String?, cause: String?) -> String {
        let body = [subject, message, cause].compactMap { $0.flatMap { $0.isEmpty ? nil : $0 } }.joined(separator: ": ")
        guard let scope, !scope.isEmpty else { return body }
        return body.isEmpty ? "[\(scope)]" : "[\(scope)] \(body)"
    }
}

package nonisolated struct AnywhereLogger {
    private let logger: Logger

    private struct LogSink: Sendable {
        let deliver: @Sendable (LogEvent) -> Void
    }

    private static let _logSink = Mutex<LogSink?>(nil)
    package static func installLogSink(_ sink: (@Sendable (LogEvent) -> Void)?) {
        let box = sink.map { LogSink(deliver: $0) }
        _logSink.withLock { $0 = box }
    }
    package static let minimumSinkLevel: Level = .info

    package enum Level: Int, Comparable, Sendable {
        case debug = 0
        case info = 1
        case warning = 2
        case error = 3

        package static func < (lhs: Level, rhs: Level) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    package init(category: String) {
        self.logger = Logger(subsystem: "com.argsment.Anywhere", category: category)
    }

    package func debug(_ scope: LogScope, _ message: @autoclosure () -> String, subject: @autoclosure () -> String? = nil) {
#if DEBUG
        let line = LogEvent(level: .debug, scope: scope, subject: subject(), message: message()).line
        logger.debug("\(line, privacy: .public)")
#endif
    }

    package func info(_ scope: LogScope, _ message: @autoclosure () -> String, subject: @autoclosure () -> String? = nil, request: UUID? = nil) {
        emit(LogEvent(level: .info, scope: scope, subject: subject(), message: message(), request: request))
    }

    package func warning(_ scope: LogScope, _ message: @autoclosure () -> String, subject: @autoclosure () -> String? = nil, request: UUID? = nil) {
        emit(LogEvent(level: .warning, scope: scope, subject: subject(), message: message(), request: request))
    }

    package func error(_ scope: LogScope, _ message: @autoclosure () -> String, subject: @autoclosure () -> String? = nil, request: UUID? = nil) {
        emit(LogEvent(level: .error, scope: scope, subject: subject(), message: message(), request: request))
    }

    package func log(_ event: LogEvent) {
        switch event.level {
        case .debug:
#if DEBUG
            let line = event.line
            logger.debug("\(line, privacy: .public)")
#endif
        case .info, .warning, .error:
            emit(event)
        }
    }

    private func emit(_ event: LogEvent) {
        let line = event.line
        switch event.level {
        case .debug: break
        case .info: logger.info("\(line, privacy: .public)")
        case .warning: logger.warning("\(line, privacy: .public)")
        case .error: logger.error("\(line, privacy: .public)")
        }

        if event.level >= Self.minimumSinkLevel {
            let sink = Self._logSink.withLock { $0 }
            sink?.deliver(event)
        }
    }
}
