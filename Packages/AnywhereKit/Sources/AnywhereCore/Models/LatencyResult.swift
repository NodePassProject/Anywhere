//
//  LatencyResult.swift
//  Anywhere
//
//  Created by NodePassProject on 5/9/26.
//

import Foundation

package nonisolated enum LatencyResult: Sendable, Hashable {
    case testing
    case success(Int)
    case failed
    case insecure

    package static let timeoutMilliseconds = 1000

    package static func measured(_ milliseconds: Int) -> LatencyResult {
        milliseconds < timeoutMilliseconds ? .success(milliseconds) : .failed
    }
}
