//
//  ConnectionMetrics.swift
//  Anywhere
//
//  Created by NodePassProject on 6/7/26.
//

import Foundation
import Synchronization

package nonisolated final class ConnectionMetrics: Sendable {
    package static let shared = ConnectionMetrics()
    
    @TaskLocal package static var currentAttempt: Attempt?
    
    // MARK: - Attempt
    
    package final class Attempt: Sendable {
        private let metrics: ConnectionMetrics
        private let generation: UInt64
        private let startedAt: ContinuousClock.Instant
        private let dialRecorded = OneShotLatch()
        private let handshakeRecorded = OneShotLatch()
        
        fileprivate init(metrics: ConnectionMetrics, generation: UInt64) {
            self.metrics = metrics
            self.generation = generation
            self.startedAt = ContinuousClock().now
        }
        
        package func noteServerResponse() {
            guard dialRecorded.claim() else { return }
            metrics.commit(.dial, elapsed, generation: generation)
        }

        package func notePayload() {
            guard handshakeRecorded.claim() else { return }
            metrics.commit(.handshake, elapsed, generation: generation)
        }
        
        private var elapsed: Duration { ContinuousClock().now - startedAt }
    }
    
    private enum Milestone {
        case dial
        case handshake
    }
    
    // MARK: - State
    
    private struct State {
        var defaultServerID: UUID?
        var generation: UInt64 = 0
        var dialMs: Int?
        var handshakeMs: Int?
        var dialTotalMs = 0
        var dialSampleCount = 0
        var handshakeTotalMs = 0
        var handshakeSampleCount = 0
        var suspendDepth = 0
    }
    
    private let state = Mutex(State())
    
    package struct Snapshot {
        package let dialMs: Int?
        package let handshakeMs: Int?
        package let avgDialMs: Int?
        package let avgHandshakeMs: Int?
    }
    
    // MARK: - Default server
    
    package func setDefaultServer(_ id: UUID?) {
        state.withLock { state in
            guard state.defaultServerID != id else { return }
            state.defaultServerID = id
            Self.clear(&state)
        }
    }
    
    // MARK: - Attempts
    
    package func beginAttempt() -> Attempt? {
        let generation: UInt64? = state.withLock { state in
            guard state.suspendDepth == 0, state.defaultServerID != nil else { return nil }
            return state.generation
        }
        return generation.map { Attempt(metrics: self, generation: $0) }
    }
    
    private func commit(_ milestone: Milestone, _ duration: Duration, generation: UInt64) {
        let ms = max(0, duration.milliseconds)
        state.withLock { state in
            guard state.generation == generation else { return }
            switch milestone {
            case .dial:
                state.dialMs = ms
                state.dialTotalMs += ms
                state.dialSampleCount += 1
            case .handshake:
                state.handshakeMs = ms
                state.handshakeTotalMs += ms
                state.handshakeSampleCount += 1
            }
        }
    }
    
    // MARK: - Suspension
    
    package func suspendRecording() {
        state.withLock { $0.suspendDepth += 1 }
    }
    
    package func resumeRecording() {
        state.withLock { state in
            if state.suspendDepth > 0 { state.suspendDepth -= 1 }
        }
    }
    
    // MARK: - Readout
    
    package func snapshot() -> Snapshot {
        state.withLock { state in
            Snapshot(
                dialMs: state.dialMs,
                handshakeMs: state.handshakeMs,
                avgDialMs: state.dialSampleCount > 0 ? state.dialTotalMs / state.dialSampleCount : nil,
                avgHandshakeMs: state.handshakeSampleCount > 0 ? state.handshakeTotalMs / state.handshakeSampleCount : nil
            )
        }
    }
    
    package func reset() {
        state.withLock { Self.clear(&$0) }
    }
    
    private static func clear(_ state: inout State) {
        state.generation &+= 1
        state.dialMs = nil
        state.handshakeMs = nil
        state.dialTotalMs = 0
        state.dialSampleCount = 0
        state.handshakeTotalMs = 0
        state.handshakeSampleCount = 0
    }
}

// MARK: - Metered connection

package nonisolated final class MeteredProxyConnection: ProxyConnection {
    private let inner: ProxyConnection
    private let attempt: ConnectionMetrics.Attempt
    
    package init(_ inner: ProxyConnection, attempt: ConnectionMetrics.Attempt) {
        self.inner = inner
        self.attempt = attempt
    }
    
    package var outerTLSVersion: TLSVersion? { inner.outerTLSVersion }
    package var deliversDatagrams: Bool { inner.deliversDatagrams }
    package var isConnected: Bool { inner.isConnected }
    
    package func send(_ data: Data) async throws { try await inner.send(data) }
    package func sendRaw(_ data: Data) async throws { try await inner.sendRaw(data) }
    package func sendDirectRaw(_ data: Data) async throws { try await inner.sendDirectRaw(data) }
    
    package func receive() async throws -> Data? { note(try await inner.receive()) }
    package func receiveRaw() async throws -> Data? { note(try await inner.receiveRaw()) }
    package func receiveDirectRaw() async throws -> Data? { note(try await inner.receiveDirectRaw()) }
    
    package func cancel() { inner.cancel() }
    package func abort() { inner.abort() }
    
    private func note(_ data: Data?) -> Data? {
        if let data, !data.isEmpty { attempt.notePayload() }
        return data
    }
}

private extension Duration {
    nonisolated var milliseconds: Int {
        let components = self.components
        return Int(components.seconds * 1_000 + components.attoseconds / 1_000_000_000_000_000)
    }
}
