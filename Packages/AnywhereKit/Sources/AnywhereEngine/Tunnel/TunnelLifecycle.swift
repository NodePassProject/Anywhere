//
//  TunnelLifecycle.swift
//  Anywhere
//
//  Created by NodePassProject on 8/13/26.
//

import Synchronization
import AnywhereCore

package nonisolated enum TunnelPhase: UInt8, AtomicRepresentable, CustomStringConvertible, PhaseTransitionable {
    case idle
    case starting
    case running
    case stopping
    case stopped

    package static func canTransition(from old: TunnelPhase, to new: TunnelPhase) -> Bool {
        switch (old, new) {
        case (.idle, .starting),
             (.stopped, .starting),
             (.starting, .running),
             (.starting, .stopping),
             (.running, .stopping),
             (.stopping, .stopped):
            return true
        default:
            return false
        }
    }

    package var description: String {
        switch self {
        case .idle: "idle"
        case .starting: "starting"
        case .running: "running"
        case .stopping: "stopping"
        case .stopped: "stopped"
        }
    }
}

package nonisolated enum IPStackAbortContext: UInt8, AtomicRepresentable {
    case none
    case teardown
}
