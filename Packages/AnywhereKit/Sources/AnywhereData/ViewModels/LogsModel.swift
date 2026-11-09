//
//  LogsModel.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import NetworkExtension
import Observation
import AnywhereCore

@MainActor
@Observable
package class LogsModel {
    package init() {}

    package enum LogLevel: String {
        case info
        case warning
        case error
    }

    package struct LogEntry: Identifiable, Equatable {
        package let id: UUID
        package let timestamp: Date
        package let level: LogLevel
        package let message: String
    }

    package private(set) var logs: [LogEntry] = []

    package func clear() {
        logs = []
    }

    private func resolveSession() async -> NETunnelProviderSession? {
        let managers = try? await NETunnelProviderManager.loadAllFromPreferences()
        guard let connection = managers?.first?.connection as? NETunnelProviderSession,
              connection.status == .connected else { return nil }
        return connection
    }
    
    package func poll() async {
        guard let session = await resolveSession() else { return }
        guard let data = try? JSONEncoder().encode(TunnelMessage.fetchLogs) else { return }

        let response = await ProviderMessageConcurrencyBridge.send(data, over: session)

        guard !Task.isCancelled else { return }

        guard let response,
              let payload = try? JSONDecoder().decode(LogsResponse.self, from: response) else { return }

        self.logs = payload.logs.map { entry in
            LogEntry(
                id: entry.id,
                timestamp: Date(timeIntervalSinceReferenceDate: entry.timestamp),
                level: LogLevel(rawValue: entry.level.rawValue) ?? .info,
                message: entry.message
            )
        }
    }
}
