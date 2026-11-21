//
//  PressureEventThrottle.swift
//  Anywhere
//
//  Created by NodePassProject on 9/1/26.
//

import Foundation
import AnywhereCore

package nonisolated struct PressureEventThrottle {
    private let scope: LogScope
    private let message: String
    private let interval: TimeInterval
    private var lastEmit: TimeInterval = -.infinity

    package init(scope: LogScope, message: String, interval: TimeInterval = 5) {
        self.scope = scope
        self.message = message
        self.interval = interval
    }

    package mutating func noteDropped(now: TimeInterval, logger: AnywhereLogger) {
        guard now - lastEmit >= interval else { return }
        logger.error(scope, message)
        lastEmit = now
    }
}
