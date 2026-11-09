//
//  MITMHTTP2FlowController.swift
//  Anywhere
//
//  Created by NodePassProject on 6/2/26.
//

import Synchronization
import AnywhereCore

package nonisolated final class MITMHTTP2FlowController: Sendable {
    package static let maxWindow = 0x7FFF_FFFF

    private struct Windows {
        var connection = 65_535
        var clientInitialStream = 65_535
        var serverConnection = 65_535
        var serverInitialStream = 65_535
    }

    private let windows = Mutex(Windows())

    package var connectionWindow: Int { windows.withLock { $0.connection } }
    package var clientInitialStreamWindow: Int { windows.withLock { $0.clientInitialStream } }
    package var serverConnectionWindow: Int { windows.withLock { $0.serverConnection } }
    package var serverInitialStreamWindow: Int { windows.withLock { $0.serverInitialStream } }

    package func takeConnection(upTo requested: Int) -> Int {
        windows.withLock { windows in
            let grant = max(0, min(windows.connection, requested))
            windows.connection -= grant
            return grant
        }
    }

    package func creditConnection(_ increment: Int) {
        windows.withLock { $0.connection = min(Self.maxWindow, $0.connection &+ increment) }
    }

    package func takeServerConnection(upTo requested: Int) -> Int {
        windows.withLock { windows in
            let grant = max(0, min(windows.serverConnection, requested))
            windows.serverConnection -= grant
            return grant
        }
    }

    package func creditServerConnection(_ increment: Int) {
        windows.withLock { $0.serverConnection = min(Self.maxWindow, $0.serverConnection &+ increment) }
    }

    package func updateInitialStreamWindow(_ newValue: Int) -> Int {
        windows.withLock { windows in
            // RFC 9113 §6.5.2: values above 2^31-1 are a FLOW_CONTROL_ERROR; clamp our model too.
            let clamped = min(newValue, Self.maxWindow)
            let delta = clamped - windows.clientInitialStream
            windows.clientInitialStream = clamped
            return delta
        }
    }

    package func updateServerInitialStreamWindow(_ newValue: Int) -> Int {
        windows.withLock { windows in
            let clamped = min(newValue, Self.maxWindow)
            let delta = clamped - windows.serverInitialStream
            windows.serverInitialStream = clamped
            return delta
        }
    }
}
