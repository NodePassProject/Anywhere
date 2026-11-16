//
//  SourceProcessResolver.swift
//  Anywhere
//
//  Created by NodePassProject on 11/15/26.
//

import Foundation
import AnywhereIP
import AnywhereCore

package actor SourceProcessResolver {
    package init() {}

#if !os(macOS)
    package static let isSupported = false

    package func process(for origin: RequestOrigin) -> TunnelRequestProcess? {
        nil
    }
#else
    package static let isSupported = true

    private struct Waiter {
        let origin: RequestOrigin
        let continuation: CheckedContinuation<TunnelRequestProcess?, Never>
    }

    private struct CachedResult {
        let process: TunnelRequestProcess?
        let expiry: TimeInterval
    }

    private struct CacheKey: Hashable {
        let transport: RequestOrigin.Transport
        let source: IPEndpoint
        let destination: IPEndpoint?

        init(_ origin: RequestOrigin, anyDestination: Bool = false) {
            transport = origin.transport
            source = origin.source
            destination = anyDestination ? nil : origin.destination
        }
    }

    private static let cacheLifetime: TimeInterval = 5
    private static let cacheCapacity = 1024

    private let socketTable = SocketTableConcurrencyBridge()
    private var cache: [CacheKey: CachedResult] = [:]
    private var waiters: [Waiter] = []
    private var isServingWaiters = false

    package func process(for origin: RequestOrigin) async -> TunnelRequestProcess? {
        if let cached = cachedResult(for: origin, now: MonotonicClock.now) {
            return cached.process
        }
        return await withCheckedContinuation { continuation in
            waiters.append(Waiter(origin: origin, continuation: continuation))
            guard !isServingWaiters else { return }
            isServingWaiters = true
            Task { await self.serveWaiters() }
        }
    }

    private func serveWaiters() async {
        while !waiters.isEmpty {
            let batch = waiters
            waiters.removeAll(keepingCapacity: true)
            let owners = await socketTable.owners(of: batch.map(\.origin))
            let now = MonotonicClock.now
            makeRoomInCache(for: batch.count, now: now)
            for (waiter, owner) in zip(batch, owners) {
                let key = CacheKey(waiter.origin, anyDestination: owner.servesAnyDestination)
                cache[key] = CachedResult(process: owner.process, expiry: now + Self.cacheLifetime)
                waiter.continuation.resume(returning: owner.process)
            }
        }
        isServingWaiters = false
    }

    private func cachedResult(for origin: RequestOrigin, now: TimeInterval) -> CachedResult? {
        let cached = cache[CacheKey(origin)]
            ?? (origin.transport == .udp ? cache[CacheKey(origin, anyDestination: true)] : nil)
        guard let cached, cached.expiry > now else { return nil }
        return cached
    }

    private func makeRoomInCache(for additions: Int, now: TimeInterval) {
        guard cache.count + additions > Self.cacheCapacity else { return }
        cache = cache.filter { $0.value.expiry > now }
        if cache.count + additions > Self.cacheCapacity {
            cache.removeAll(keepingCapacity: true)
        }
    }
#endif
}
