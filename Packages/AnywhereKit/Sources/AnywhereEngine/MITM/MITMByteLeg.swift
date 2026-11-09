//
//  MITMByteLeg.swift
//  Anywhere
//
//  Created by NodePassProject on 6/21/26.
//

import Foundation
import Synchronization
import AnywhereCore

package nonisolated protocol MITMByteLeg: AnyObject, Sendable {
    var negotiatedALPN: String { get }

    func prependToReceiveBuffer(_ data: Data)

    func receive() async throws -> Data?

    func send(_ data: Data) async throws

    func send(contentsOf parts: [Data]) async throws

    func cancel()
}

extension TLSRecordConnection: MITMByteLeg {}

package nonisolated final class PlaintextLeg: MITMByteLeg, Sendable {
    package let negotiatedALPN: String = ""

    private let transport: any ByteTransport

    private enum Phase: PhaseTransitionable {
        case open
        case cancelled

        static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.open, .cancelled):
                return true
            default:
                return false
            }
        }
    }

    private struct State: PhaseHolding {
        var phase: Phase = .open
        var prepended = Data()
    }
    private let state = Mutex(State())

    package init(transport: any ByteTransport) {
        self.transport = transport
    }

    package func prependToReceiveBuffer(_ data: Data) {
        guard !data.isEmpty else { return }
        state.withLock { state in
            if state.prepended.isEmpty {
                state.prepended = data
            } else {
                var merged = Data(capacity: data.count + state.prepended.count)
                merged.append(data)
                merged.append(state.prepended)
                state.prepended = merged
            }
        }
    }

    package func receive() async throws -> Data? {
        // Deliver any handshake-buffered bytes first; extract under the lock.
        let (buffered, isCancelled): (Data?, Bool) = state.withLock { state in
            if !state.prepended.isEmpty {
                let data = state.prepended
                state.prepended = Data()
                return (data, false)
            }
            return (nil, state.phase == .cancelled)
        }
        if let buffered { return buffered }
        if isCancelled { return nil }

        switch try await transport.receive() {
        case .bytes(let data): return data
        case .end:             return nil
        }
    }

    package func send(_ data: Data) async throws {
        try await transport.send(data)
    }

    package func send(contentsOf parts: [Data]) async throws {
        if parts.count == 1, parts[0].startIndex == 0 {
            try await transport.send(parts[0])
            return
        }
        var joined = Data(capacity: parts.reduce(0) { $0 + $1.count })
        for part in parts { joined.append(part) }
        try await transport.send(joined)
    }

    package func cancel() {
        let claimed = state.withLock { state -> Bool in
            guard state.transition(to: .cancelled) else { return false }
            state.prepended = Data()
            return true
        }
        guard claimed else { return }
        transport.cancel()
    }
}
