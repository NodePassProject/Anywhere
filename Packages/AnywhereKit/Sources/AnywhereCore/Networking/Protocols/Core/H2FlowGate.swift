//
//  H2FlowGate.swift
//  Anywhere
//
//  Created by NodePassProject on 7/17/26.
//

import Foundation

package nonisolated struct H2FlowGate {
    package init() {}

    private var waiters: [AsyncStream<Never>.Continuation] = []
    
    package mutating func enroll() -> AsyncStream<Never> {
        let (stream, continuation) = AsyncStream.makeStream(of: Never.self)
        waiters.append(continuation)
        return stream
    }
    
    package mutating func wakeAll() {
        for continuation in waiters { continuation.finish() }
        waiters.removeAll()
    }
    
    package static func park(_ enrollUnderLock: () -> AsyncStream<Never>?) async {
        guard !Task.isCancelled, let stream = enrollUnderLock() else { return }
        for await _ in stream {}
    }
}
