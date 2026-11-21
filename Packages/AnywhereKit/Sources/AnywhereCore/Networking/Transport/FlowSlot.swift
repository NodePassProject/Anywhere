//
//  FlowSlot.swift
//  Anywhere
//
//  Created by NodePassProject on 7/14/26.
//

import Foundation

nonisolated private let logger = AnywhereLogger(category: "FlowSlot")

package nonisolated final class FlowSlot: Sendable {

    private let scope: LogScope
    private let subject: String
    private let released = OneShotLatch()

    package init(scope: LogScope, subject: String) {
        self.scope = scope
        self.subject = subject
    }

    package func release() {
        if !released.claim() {
            logger.error(scope, "Flow slot released twice", subject: subject)
        }
    }

    deinit {
        guard !released.isClaimed else { return }
        logger.error(scope, "Flow slot leaked", subject: subject)
    }
}
