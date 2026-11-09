//
//  Deadline.swift
//  Anywhere
//
//  Created by NodePassProject on 10/11/26.
//

import Foundation

package nonisolated struct Deadline: Sendable, Hashable {
    package var at: MonotonicClock.Instant
    package var precision: TimerPrecision

    package init(at: MonotonicClock.Instant, precision: TimerPrecision) {
        self.at = at
        self.precision = precision
    }

    package init(in duration: Duration, precision: TimerPrecision) {
        self.init(at: MonotonicClock.instant.advanced(by: duration), precision: precision)
    }

    package init(atSeconds seconds: TimeInterval, precision: TimerPrecision) {
        self.init(at: MonotonicClock.Instant(seconds: seconds), precision: precision)
    }

    package var scheduledAt: MonotonicClock.Instant { precision.aligned(at) }

    package func tolerance(now: MonotonicClock.Instant = MonotonicClock.instant) -> Duration {
        precision.tolerance(forRemaining: now.duration(to: scheduledAt))
    }

    package func isDue(at now: MonotonicClock.Instant = MonotonicClock.instant) -> Bool {
        scheduledAt <= now
    }
}

extension Task where Success == Never, Failure == Never {
    package nonisolated static func sleep(for duration: Duration, precision: TimerPrecision) async throws {
        try await Task.sleep(
            for: duration,
            tolerance: precision.tolerance(forRemaining: duration),
            clock: .continuous
        )
    }

    package nonisolated static func sleep(seconds: TimeInterval, precision: TimerPrecision) async throws {
        try await sleep(for: .seconds(max(0, seconds)), precision: precision)
    }

    package nonisolated static func sleep(until deadline: Deadline) async throws {
        let now = MonotonicClock.instant
        try await Task.sleep(
            until: MonotonicClock.continuousInstant(for: deadline.scheduledAt),
            tolerance: deadline.tolerance(now: now),
            clock: .continuous
        )
    }
}
