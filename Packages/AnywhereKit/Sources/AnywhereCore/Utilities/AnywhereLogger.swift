//
//  AnywhereLogger.swift
//  Anywhere
//
//  Created by NodePassProject on 4/8/26.
//

import os.log
import Foundation
import Synchronization

package nonisolated struct AnywhereLogger {
    private let logger: Logger

    private struct LogSink: Sendable {
        let deliver: @Sendable (String, Level) -> Void
    }

    private static let _logSink = Mutex<LogSink?>(nil)
    package static func installLogSink(_ sink: (@Sendable (String, Level) -> Void)?) {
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

    package func debug(_ message: @autoclosure () -> String) {
#if DEBUG
        let text = message()
        logger.debug("\(text, privacy: .public)")
#endif
    }
    package func info(_ message: @autoclosure () -> String) { emit(message(), level: .info) }
    package func warning(_ message: @autoclosure () -> String) { emit(message(), level: .warning) }
    package func error(_ message: @autoclosure () -> String) { emit(message(), level: .error) }

    package func log(_ message: @autoclosure () -> String, level: Level) {
        switch level {
        case .debug: debug(message())
        case .info, .warning, .error: emit(message(), level: level)
        }
    }

    private func emit(_ message: String, level: Level) {
        switch level {
        case .debug: break // unreachable: debug() logs to os.log directly
        case .info: logger.info("\(message, privacy: .public)")
        case .warning: logger.warning("\(message, privacy: .public)")
        case .error: logger.error("\(message, privacy: .public)")
        }

        if level >= Self.minimumSinkLevel {
            let sink = Self._logSink.withLock { $0 }
            sink?.deliver(message, level)
        }
    }
}
