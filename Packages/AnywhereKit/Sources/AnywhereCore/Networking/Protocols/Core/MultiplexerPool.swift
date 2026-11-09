//
//  MultiplexerPool.swift
//  Anywhere
//
//  Created by NodePassProject on 4/14/26.
//

import Foundation
import Synchronization

// MARK: - MultiplexerPolicy

package nonisolated struct MultiplexerPolicy {
    package var idleTimeout: TimeInterval
    package var idleCheckInterval: TimeInterval
    package var minIdleKeep: Int
    package var softCapPerKey: Int
    package var hardCapPerKey: Int

    package init(
        idleTimeout: TimeInterval,
        idleCheckInterval: TimeInterval,
        minIdleKeep: Int = 0,
        softCapPerKey: Int = 0,
        hardCapPerKey: Int = 0
    ) {
        self.idleTimeout = idleTimeout
        self.idleCheckInterval = idleCheckInterval
        self.minIdleKeep = minIdleKeep
        self.softCapPerKey = softCapPerKey
        self.hardCapPerKey = hardCapPerKey
    }
}

// MARK: - MultiplexerPool

package nonisolated final class MultiplexerPool<S: Multiplexer & Sendable, Extra: Sendable>: Sendable {
    package enum Phase: PhaseTransitionable {
        case open, closed

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.open, .closed):
                return true
            default:
                return false
            }
        }
    }

    package struct PoolState: PhaseHolding {
        package var phase: Phase = .open

        package var multiplexers: [String: [S]] = [:]
        
        package var lastActivity: [ObjectIdentifier: TimeInterval] = [:]

        package var idleCheck: DeadlineToken?
        package var policy: MultiplexerPolicy?
        
        package var extra: Extra
    }

    package let state: Mutex<PoolState>

    package init(extra: Extra) {
        state = Mutex(PoolState(extra: extra))
    }
    
    deinit {
        state.withLock { $0.idleCheck?.cancel() }
    }

    package static func makeKey(host: String, port: UInt16, sni: String) -> String {
        "\(host):\(port):\(sni)"
    }

    // MARK: - Idle eviction

    package func startIdleEviction(_ policy: MultiplexerPolicy) {
        let stale: DeadlineToken? = state.withLock { state in
            state.policy = policy
            let stale = state.idleCheck
            state.idleCheck = nil
            return stale
        }
        stale?.cancel()
        armIdleCheck()
    }

    package func noteMultiplexersChanged() {
        armIdleCheck()
    }

    private func armIdleCheck() {
        state.withLock { state in
            guard state.phase == .open,
                  let policy = state.policy,
                  state.idleCheck == nil,
                  state.multiplexers.values.contains(where: { !$0.isEmpty }) else { return }
            state.idleCheck = TickScheduler.shared.schedule(
                in: .seconds(policy.idleCheckInterval),
                precision: .relaxed
            ) { [weak self] in self?.idleCheckFired() }
        }
    }

    private func idleCheckFired() {
        state.withLock { $0.idleCheck = nil }
        runIdleEviction()
        armIdleCheck()
    }

    private func runIdleEviction() {
        let now = MonotonicClock.now
        
        let toClose: [S] = state.withLock { state -> [S] in
            guard let policy = state.policy else { return [] }
            var toClose: [S] = []
            for key in Array(state.multiplexers.keys) {
                guard let multiplexers = state.multiplexers[key] else { continue }
                var idle = multiplexers.filter { $0.activeStreamCount == 0 && !$0.isClosed }
                if policy.minIdleKeep > 0 || policy.softCapPerKey > 0 {
                    idle.sort { (state.lastActivity[ObjectIdentifier($0)] ?? 0) > (state.lastActivity[ObjectIdentifier($1)] ?? 0) }
                }
                for (index, multiplexer) in idle.enumerated() {
                    if index < policy.minIdleKeep {
                        state.lastActivity[ObjectIdentifier(multiplexer)] = now
                        continue
                    }
                    let surplus = policy.softCapPerKey > 0 && index >= policy.softCapPerKey
                    let age = now - (state.lastActivity[ObjectIdentifier(multiplexer)] ?? now)
                    if surplus || age > policy.idleTimeout {
                        state.multiplexers[key]?.removeAll { $0 === multiplexer }
                        state.lastActivity.removeValue(forKey: ObjectIdentifier(multiplexer))
                        toClose.append(multiplexer)
                    }
                }
                if state.multiplexers[key]?.isEmpty == true { state.multiplexers.removeValue(forKey: key) }
            }
            return toClose
        }

        for multiplexer in toClose { multiplexer.close(error: nil) }
    }

    // MARK: - Removal / teardown

    package func removeMultiplexer(_ multiplexer: S, key: String) {
        state.withLock { state in
            state.multiplexers[key]?.removeAll { $0 === multiplexer }
            if state.multiplexers[key]?.isEmpty == true {
                state.multiplexers.removeValue(forKey: key)
            }
            state.lastActivity.removeValue(forKey: ObjectIdentifier(multiplexer))
        }
    }

    private func takeAll(_ state: inout PoolState) -> [S] {
        let all = state.multiplexers.values.flatMap { $0 }
        state.multiplexers.removeAll()
        state.lastActivity.removeAll()
        return all
    }

    package func drainAll() {
        let all: [S] = state.withLock { takeAll(&$0) }
        for multiplexer in all {
            multiplexer.close(error: nil)
        }
    }

    package func retire() {
        let taken: (all: [S], idleCheck: DeadlineToken?) = state.withLock { state in
            state.transition(to: .closed)
            let idleCheck = state.idleCheck
            state.idleCheck = nil
            return (takeAll(&state), idleCheck)
        }
        taken.idleCheck?.cancel()
        for multiplexer in taken.all {
            multiplexer.close(error: nil)
        }
    }
}
