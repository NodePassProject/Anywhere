//
//  ActivityModel.swift
//  Anywhere
//
//  Created by NodePassProject on 9/23/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package class ActivityModel {
    package init() {}

    package struct Entry: Identifiable, Equatable {
        package let id: UUID
        package let host: String
        package let port: UInt16
        package let routeTarget: RouteTarget
        package let defaultRouteTarget: RouteTarget
        package let ruleSetName: String?
        package let state: TunnelActivityState
        package let startedAt: Date
        package let endedAt: Date?
        package let bytesIn: Int64
        package let bytesOut: Int64
    }
    
    package private(set) var active: [Entry] = []
    package private(set) var closed: [Entry] = []
    package private(set) var isLoaded = false

    package func poll(_ proto: TunnelActivityProtocol, using tunnel: TunnelController) async {
        guard let response = await tunnel.send(.fetchActivity(proto)),
              !Task.isCancelled,
              let payload = try? JSONDecoder().decode(ActivityResponse.self, from: response) else { return }
        apply(payload.entries)
    }

    private func apply(_ entries: [TunnelActivityEntry]) {
        var active: [Entry] = []
        var closed: [Entry] = []
        for entry in entries {
            let model = Entry(
                id: entry.id,
                host: entry.host,
                port: entry.port,
                routeTarget: entry.routeTarget,
                defaultRouteTarget: entry.defaultRouteTarget,
                ruleSetName: entry.ruleSetName,
                state: entry.state,
                startedAt: Date(timeIntervalSinceReferenceDate: entry.startedAt),
                endedAt: entry.endedAt.map(Date.init(timeIntervalSinceReferenceDate:)),
                bytesIn: entry.bytesIn,
                bytesOut: entry.bytesOut
            )
            if entry.state == .closed {
                closed.append(model)
            } else {
                active.append(model)
            }
        }
        self.active = active.sorted { $0.startedAt > $1.startedAt }
        self.closed = closed.sorted { ($0.endedAt ?? $0.startedAt) > ($1.endedAt ?? $1.startedAt) }
        isLoaded = true
    }
}
