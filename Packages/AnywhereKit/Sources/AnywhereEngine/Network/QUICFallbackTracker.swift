//
//  QUICFallbackTracker.swift
//  Anywhere
//
//  Created by NodePassProject on 11/22/26.
//

import Foundation
import Synchronization
import AnywhereCore

package nonisolated final class QUICFallbackTracker: Sendable {
    private struct Key: Hashable {
        let host: String
        let port: UInt16

        init(_ host: String, _ port: UInt16) {
            self.host = host.lowercased()
            self.port = port
        }
    }

    private enum Verdict {
        case probing
        case quicOnly
        case fallback
    }

    private struct Entry {
        var verdict: Verdict
        var probedAt: TimeInterval
        var usedAt: TimeInterval
    }

    private struct State {
        var entries: [Key: Entry] = [:]
        var recentTCP: [Key: TimeInterval] = [:]

        func sawTCP(to key: Key, before now: TimeInterval) -> Bool {
            recentTCP[key].map { now - $0 <= TunnelConstants.quicFallbackWindow } ?? false
        }

        mutating func rememberTCP(to key: Key, at now: TimeInterval) {
            if recentTCP[key] == nil, recentTCP.count >= TunnelLimits.udpMaxQUICVerdicts {
                recentTCP = recentTCP.filter { now - $0.value <= TunnelConstants.quicFallbackWindow }
                guard recentTCP.count < TunnelLimits.udpMaxQUICVerdicts else { return }
            }
            recentTCP[key] = now
        }

        mutating func store(_ entry: Entry, for key: Key) {
            if entries[key] == nil, entries.count >= TunnelLimits.udpMaxQUICVerdicts,
               let oldest = entries.min(by: { $0.value.usedAt < $1.value.usedAt })?.key {
                entries.removeValue(forKey: oldest)
            }
            entries[key] = entry
        }
    }

    private let state = Mutex(State())

    package init() {}

    package func admitsQUIC(host: String, port: UInt16, now: TimeInterval = MonotonicClock.now) -> Bool {
        let key = Key(host, port)
        return state.withLock { state in
            var entry = state.entries[key] ?? Entry(verdict: .probing, probedAt: -.infinity, usedAt: now)
            entry.usedAt = now
            if entry.verdict == .probing {
                let elapsed = now - entry.probedAt
                if elapsed > TunnelConstants.quicFallbackWindow {
                    entry.probedAt = now
                    if state.sawTCP(to: key, before: now) {
                        entry.verdict = .fallback
                    }
                } else if elapsed >= TunnelConstants.quicFallbackGrace {
                    entry.verdict = .quicOnly
                }
            }
            state.store(entry, for: key)
            return entry.verdict == .quicOnly
        }
    }

    package func isQUICOnly(host: String, port: UInt16) -> Bool {
        let key = Key(host, port)
        return state.withLock { $0.entries[key]?.verdict == .quicOnly }
    }

    package func noteTCP(host: String, port: UInt16, now: TimeInterval = MonotonicClock.now) {
        let key = Key(host, port)
        state.withLock { state in
            if var entry = state.entries[key] {
                guard entry.verdict != .fallback else { return }
                if now - entry.probedAt <= TunnelConstants.quicFallbackWindow {
                    entry.verdict = .fallback
                    state.entries[key] = entry
                    return
                }
                guard entry.verdict == .probing else { return }
            }
            state.rememberTCP(to: key, at: now)
        }
    }
}
