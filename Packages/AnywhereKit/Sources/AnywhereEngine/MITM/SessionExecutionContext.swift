//
//  SessionExecutionContext.swift
//  Anywhere
//
//  Created by NodePassProject on 7/15/26.
//

import Foundation
import AnywhereCore

package nonisolated final class SessionExecutionContext: Sendable {
    package let executor: BridgeExecutor

    package init(label: String) {
        self.executor = BridgeExecutor(label: label)
    }

    private var queue: DispatchQueue { executor.queue }

    package func enqueue(_ work: @escaping @convention(block) @Sendable () -> Void) {
        queue.async(execute: work)
    }
}
