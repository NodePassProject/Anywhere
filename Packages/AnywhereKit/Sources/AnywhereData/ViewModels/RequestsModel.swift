//
//  RequestsModel.swift
//  Anywhere
//
//  Created by NodePassProject on 5/18/26.
//

import Foundation
import NetworkExtension
import Observation
import AnywhereCore

@MainActor
@Observable
package class RequestsModel {
    package init() {}

    package struct Entry: Identifiable, Equatable {
        package enum `Protocol`: String {
            case tcp
            case udp
            case quic
            case unknown
        }
        
        package let id: UUID
        package let timestamp: Date
        package let `protocol`: `Protocol`
        package let host: String
        package let port: UInt16
        package let routeTarget: RouteTarget
        package let ruleSetName: String?
        package let defaultRouteTarget: RouteTarget?
        package let state: TunnelRequestState
        package let endedAt: Date?
        package let bytesIn: Int64
        package let bytesOut: Int64
        package let closeReason: TunnelRequestCloseReason?
        package let closeDetail: String?
    }

    package private(set) var requests: [Entry] = []

    package func clear() {
        requests = []
    }

    private func resolveSession() async -> NETunnelProviderSession? {
        let managers = try? await NETunnelProviderManager.loadAllFromPreferences()
        guard let connection = managers?.first?.connection as? NETunnelProviderSession,
              connection.status == .connected else { return nil }
        return connection
    }
    
    package func poll() async {
        guard let session = await resolveSession() else { return }
        guard let data = try? JSONEncoder().encode(TunnelMessage.fetchRequests) else { return }

        let response = await ProviderMessageConcurrencyBridge.send(data, over: session)

        guard !Task.isCancelled else { return }

        guard let response,
              let payload = try? JSONDecoder().decode(RequestsResponse.self, from: response) else { return }

        self.requests = payload.requests.map { entry in
            var `protocol`: Entry.`Protocol`
            switch entry.protocol {
            case .tcp:
                `protocol` = .tcp
            case .udp:
                if entry.port == 443 {
                    `protocol` = .quic
                } else {
                    `protocol` = .udp
                }
            case .unknown:
                `protocol` = .unknown
            }
            return Entry(
                id: entry.id,
                timestamp: Date(timeIntervalSinceReferenceDate: entry.timestamp),
                protocol: `protocol`,
                host: entry.host,
                port: entry.port,
                routeTarget: entry.routeTarget,
                ruleSetName: entry.ruleSetName,
                defaultRouteTarget: entry.defaultRouteTarget,
                state: entry.state,
                endedAt: entry.endedAt.map(Date.init(timeIntervalSinceReferenceDate:)),
                bytesIn: entry.bytesIn,
                bytesOut: entry.bytesOut,
                closeReason: entry.closeReason,
                closeDetail: entry.closeDetail
            )
        }
    }
}
