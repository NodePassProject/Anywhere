//
//  FlowSlot.swift
//  Anywhere
//
//  Created by NodePassProject on 7/14/26.
//

import Foundation

nonisolated private let logger = AnywhereLogger(category: "FlowSlot")

package nonisolated final class FlowSlot: Sendable {

    private let context: String
    private let released = OneShotLatch()

    package init(context: String) {
        self.context = context
    }

    package func release() {
        if !released.claim() {
            logger.error("\(context): Flow slot released twice")
        }
    }

    deinit {
        guard !released.isClaimed else { return }
        logger.error("\(context): Flow slot leaked")
    }
}
