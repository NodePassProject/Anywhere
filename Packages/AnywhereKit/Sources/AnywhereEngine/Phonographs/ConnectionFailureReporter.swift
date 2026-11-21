//
//  ConnectionFailureReporter.swift
//  Anywhere
//
//  Created by NodePassProject on 4/18/26.
//

import Foundation
import AnywhereCore

package nonisolated final class ConnectionFailureReporter {
    private let scope: LogScope
    private let logger: AnywhereLogger
    private let record: RequestLog.Record
    private var reported = false

    package init(scope: LogScope, logger: AnywhereLogger, record: RequestLog.Record) {
        self.scope = scope
        self.logger = logger
        self.record = record
    }

    package func report(operation: String, endpoint: @autoclosure () -> String, error: Error) {
        guard !reported else { return }
        reported = true
        guard AnywhereError.logLevel(of: error) != nil else { return }
        let message = "\(operation) failed"
        record.setCloseReason(.failed, detail: "\(message): \(AnywhereError.cause(of: error, reportedIn: scope))")
        logger.report(scope, message, subject: endpoint(), error: error, request: record.id)
    }

    package func markReported() {
        reported = true
    }
}
