//
//  BackgroundActivity.swift
//  Anywhere
//
//  Created by NodePassProject on 9/1/26.
//

import Foundation
import AnywhereCore

package nonisolated final class BackgroundActivity: Sendable {
    #if os(macOS)
    nonisolated(unsafe) private let token: NSObjectProtocol

    package init(reason: String) {
        token = ProcessInfo.processInfo.beginActivity(options: [.userInitiated, .suddenTerminationDisabled], reason: reason)
    }

    package func end() {
        ProcessInfo.processInfo.endActivity(token)
    }
    #else
    private let release = DispatchSemaphore(value: 0)

    package init(reason: String) {
        ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { [release] expired in
            guard !expired else { return }
            release.wait()
        }
    }

    package func end() {
        release.signal()
    }
    #endif
}
