//
//  RequestLog.swift
//  Anywhere
//
//  Created by NodePassProject on 5/18/26.
//

import Foundation
import Synchronization
import AnywhereCore

package nonisolated final class RequestLog: Sendable {
    package typealias Entry = TunnelRequestEntry

    private let entries = Mutex<[Entry]>([])
    private let defaultRouteTarget = Mutex<RouteTarget>(.direct)
    private let processResolver: SourceProcessResolver

    package init(processResolver: SourceProcessResolver) {
        self.processResolver = processResolver
    }

    package func setDefaultRouteTarget(_ target: RouteTarget) {
        defaultRouteTarget.withLock { $0 = target }
    }

    package func record(
        source: RequestSource?,
        protocol: TunnelRequestProtocol,
        host: String,
        port: UInt16,
        routeTarget: RouteTarget,
        ruleSetName: String? = nil
    ) {
        var entry = Entry(
            timestamp: CFAbsoluteTimeGetCurrent(),
            protocol: `protocol`,
            host: host,
            port: port,
            routeTarget: routeTarget,
            ruleSetName: ruleSetName,
            defaultRouteTarget: defaultRouteTarget.withLock { $0 }
        )
        guard let source, SourceProcessResolver.isSupported else {
            append(entry)
            return
        }
        if case .resolved(let process) = source.process {
            entry.process = process
            append(entry)
            return
        }
        Task { [entry] in
            var entry = entry
            entry.process = await processResolver.process(for: source.origin)
            append(entry)
        }
    }

    private func append(_ entry: Entry) {
        entries.withLock { entries in
            entries.append(entry)
            Self.compact(&entries, now: CFAbsoluteTimeGetCurrent())
        }
    }

    package func snapshot() -> [Entry] {
        let now = CFAbsoluteTimeGetCurrent()
        return entries.withLock { entries in
            Self.compact(&entries, now: now)
            return entries
        }
    }

    private static func compact(_ entries: inout [Entry], now: CFAbsoluteTime) {
        let cutoff = now - TunnelConstants.requestLogRetentionInterval
        entries.removeAll { $0.timestamp < cutoff }
        if entries.count > TunnelConstants.requestLogMaxEntries {
            entries.removeFirst(entries.count - TunnelConstants.requestLogMaxEntries)
        }
    }
}
