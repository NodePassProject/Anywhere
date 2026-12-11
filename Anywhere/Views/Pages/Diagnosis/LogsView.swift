//
//  LogsView.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct LogsView: View {
    let logs: [LogsModel.LogEntry]
    let searchText: String
    @Binding var selection: Set<UUID>

    var body: some View {
        let logs = logs.filter(matches)
        List(logs.reversed(), selection: $selection) { entry in
            Group {
                if entry.stack.isEmpty {
                    LogRow(entry: entry)
                } else {
                    NavigationLink {
                        LogDetailView(entry: entry)
                    } label: {
                        LogRow(entry: entry)
                    }
                }
            }
            .contextMenu {
                Button("Copy", systemImage: "doc.on.doc") {
                    UIPasteboard.general.string = entry.formatted
                }
            }
        }
        .animation(.default, value: logs)
        .overlay {
            if logs.isEmpty {
                if searchText.isEmpty {
                    ContentUnavailableView("No Recent Logs", systemImage: "checkmark.circle")
                } else {
                    ContentUnavailableView.search(text: searchText)
                }
            }
        }
    }

    private func matches(_ entry: LogsModel.LogEntry) -> Bool {
        guard !searchText.isEmpty else { return true }
        return entry.headline.localizedStandardContains(searchText)
            || entry.layer?.localizedStandardContains(searchText) == true
    }
}

private struct LogRow: View {
    let entry: LogsModel.LogEntry

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: entry.level.iconName)
                .foregroundStyle(entry.level.color)
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 4) {
                Text(entry.headline)
                    .font(.system(size: 10).monospaced())
                    .lineLimit(3)
                Text(entry.timestamp, format: .dateTime.hour().minute().second())
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

extension LogsModel.LogEntry {
    var formatted: String {
        let time = timestamp.formatted(.dateTime.hour().minute().second())
        let level = switch level {
        case .info: "INFO"
        case .warning: "WARN"
        case .error: "ERROR"
        }
        return "\(time) [\(level)] \(report)"
    }
}

extension LogsModel.LogLevel {
    var iconName: String {
        switch self {
        case .info: "info.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .error: "xmark.circle.fill"
        }
    }

    var color: Color {
        switch self {
        case .info: .secondary
        case .warning: .orange
        case .error: .red
        }
    }
}
