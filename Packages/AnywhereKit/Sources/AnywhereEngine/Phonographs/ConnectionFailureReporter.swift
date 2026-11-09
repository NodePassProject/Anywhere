//
//  ConnectionFailureReporter.swift
//  Anywhere
//
//  Created by NodePassProject on 4/18/26.
//

import Foundation
import AnywhereCore

package nonisolated final class ConnectionFailureReporter {
    private let prefix: String
    private let logger: AnywhereLogger
    private var reported = false

    package init(prefix: String, logger: AnywhereLogger) {
        self.prefix = prefix
        self.logger = logger
    }

    package func report(operation: String, endpoint: @autoclosure () -> String, error: Error) {
        guard !reported else { return }
        reported = true
        guard let level = AnywhereError.logLevel(of: error) else { return }
        logger.log("\(prefix) \(endpoint()): \(operation) failed: \(AnywhereError.logDescription(error))", level: level)
    }

    package func markReported() {
        reported = true
    }
}
