//
//  AWNotificationCenter.swift
//  Anywhere
//
//  Created by NodePassProject on 6/26/26.
//

import Foundation

package actor AWNotificationCenter {

    // MARK: - Public API

    package static func post(_ change: AWCore.Change) {
        Task { await shared.schedule(change) }
    }

    package static func observe(_ changes: Set<AWCore.Change> = Set(AWCore.Change.allCases)) -> AsyncStream<AWCore.Change> {
        AWCore.environment.changes.subscribe(to: changes)
    }

    // MARK: - Throttled Posting

    private static let shared = AWNotificationCenter()
    private static let throttleInterval: Duration = .seconds(1)

    private var lastPostTimes: [AWCore.Change: ContinuousClock.Instant] = [:]
    private var pendingTasks: [AWCore.Change: Task<Void, Never>] = [:]

    private func schedule(_ change: AWCore.Change) {
        pendingTasks[change]?.cancel()
        pendingTasks[change] = nil

        let now = ContinuousClock.now
        if let last = lastPostTimes[change], now - last < Self.throttleInterval {
            let delay = Self.throttleInterval - (now - last)
            pendingTasks[change] = Task {
                try? await Task.sleep(for: delay, precision: .relaxed)
                guard !Task.isCancelled else { return }
                self.fire(change)
            }
        } else {
            lastPostTimes[change] = now
            Self.emit(change)
        }
    }

    private func fire(_ change: AWCore.Change) {
        lastPostTimes[change] = ContinuousClock.now
        pendingTasks[change] = nil
        Self.emit(change)
    }

    private static func emit(_ change: AWCore.Change) {
        AWCore.environment.changes.publish(change)
    }
}
