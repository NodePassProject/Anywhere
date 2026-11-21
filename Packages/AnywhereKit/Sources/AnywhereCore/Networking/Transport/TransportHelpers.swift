//
//  TransportHelpers.swift
//  Anywhere
//
//  Created by NodePassProject on 7/6/26.
//

import Foundation

// MARK: - AnywhereError

extension AnywhereError {
    package nonisolated static func networkFailure(_ error: Error, operation: Transport.Operation) -> AnywhereError {
        if error is CancellationError { return .transport(.terminated) }
        if let anywhereError = error as? AnywhereError { return anywhereError }
        return .transport(.connectionFailed(endpoint: nil, detail: error.localizedDescription))
    }

    package nonisolated static func socketFailure(_ code: Int32, operation: Transport.Operation) -> any Error {
        if code == ECANCELED { return CancellationError() }
        return AnywhereError.transport(.posix(operation, errno: code))
    }
}
