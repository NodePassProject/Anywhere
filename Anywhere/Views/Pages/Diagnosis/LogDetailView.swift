//
//  LogDetailView.swift
//  Anywhere
//
//  Created by NodePassProject on 12/10/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct LogDetailView: View {
    let entry: LogsModel.LogEntry

    var body: some View {
        List {
            Section {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: entry.level.iconName)
                        .foregroundStyle(entry.level.color)
                        .frame(width: 16)
                    VStack(alignment: .leading, spacing: 4) {
                        if let layer = entry.layer {
                            TagBadge(text: layer, color: entry.level.color)
                        }
                        Text(entry.headline)
                            .font(.system(size: 12).monospaced())
                            .textSelection(.enabled)
                        Text(entry.timestamp, format: .dateTime.hour().minute().second())
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Section("Stack Trace") {
                ForEach(Array(entry.stack.enumerated()), id: \.offset) { _, frame in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            TagBadge(text: frame.layer.rawValue, color: .gray)
                            Text(frame.operation)
                                .font(.system(size: 12).monospaced())
                        }
                        if let subject = frame.subject {
                            Text(subject)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
                }
            }
        }
        .navigationTitle("Details")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Copy", systemImage: "doc.on.doc") {
                    UIPasteboard.general.string = entry.formatted
                }
            }
        }
    }
}
