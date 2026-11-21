//
//  TracedError.swift
//  Anywhere
//
//  Created by NodePassProject on 11/20/26.
//

import Foundation

package nonisolated struct TracedError: Error {
    package struct Frame: Sendable, Equatable {
        package let layer: LogScope
        package let operation: String
        package let subject: String?

        package var description: String {
            let label = "\(layer.rawValue) \(operation)"
            return subject.map { "\(label) (\($0))" } ?? label
        }
    }

    package let root: any Error
    package private(set) var frames: [Frame]

    fileprivate init(root: any Error, frame: Frame) {
        self.root = root
        self.frames = [frame]
    }

    fileprivate func adding(_ frame: Frame) -> TracedError {
        var copy = self
        copy.frames.append(frame)
        return copy
    }

    package var chainDescription: String {
        var parts = frames.reversed().map(\.description)
        if let root = root as? AnywhereError, root.scope == frames.first?.layer {
            parts.append(root.conciseDescription)
        } else {
            parts.append(AnywhereError.logDescription(root))
        }
        return parts.joined(separator: " ← ")
    }
}

nonisolated extension TracedError: LocalizedError {
    package var errorDescription: String? { chainDescription }
}

nonisolated extension Error {
    package func traced(
        _ layer: LogScope,
        _ operation: @autoclosure () -> String,
        subject: @autoclosure () -> String? = nil
    ) -> any Error {
        guard !AnywhereError.isSignal(self) else { return self }
        let frame = TracedError.Frame(layer: layer, operation: operation(), subject: subject())
        if let traced = self as? TracedError {
            return traced.frames.last == frame ? traced : traced.adding(frame)
        }
        return TracedError(root: self, frame: frame)
    }
}

nonisolated extension LogScope {
    package init(_ wire: AnywhereError.Wire) {
        self.init(rawValue: wire.rawValue)
    }
}
