//
//  RequestsView.swift
//  Anywhere
//
//  Created by NodePassProject on 5/18/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct RequestsView: View {
    @State private var requestsModel = RequestsModel()
    @Environment(Operations.self) private var operations
    @Environment(RoutingRuleSetStore.self) private var ruleSetStore
    @Environment(ConfigurationStore.self) private var configStore
    @Environment(ChainStore.self) private var chainStore
    @Environment(ProxySelection.self) private var proxySelection: ProxySelection?
    @State private var selection = Set<UUID>()
    @State private var editMode: EditMode = .inactive
    @State private var searchText = ""
    @State private var protocolFilter: ProtocolFilter = .all

    var body: some View {
        let requests = requestsModel.requests.filter(matches)
        let active = requests
            .filter { $0.state != .closed }
            .sorted { $0.timestamp > $1.timestamp }
        let closed = requests
            .filter { $0.state == .closed }
            .sorted { ($0.endedAt ?? $0.timestamp, $0.timestamp) > ($1.endedAt ?? $1.timestamp, $1.timestamp) }
        List(selection: $selection) {
            if !active.isEmpty {
                Section {
                    ForEach(active, content: row)
                } header: {
                    sectionHeader("Active", count: active.count)
                }
            }
            if !closed.isEmpty {
                Section {
                    ForEach(closed, content: row)
                } header: {
                    sectionHeader("Closed", count: closed.count)
                }
            }
        }
        .environment(\.editMode, $editMode)
        .animation(.default, value: requests)
        .overlay {
            if requests.isEmpty {
                if searchText.isEmpty {
                    ContentUnavailableView("No Recent Requests", systemImage: "network")
                } else {
                    ContentUnavailableView.search(text: searchText)
                }
            }
        }
        .navigationTitle("Requests")
        .searchable(text: $searchText)
        .toolbar {
            if editMode == .active {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(selection.isEmpty ? "Cancel" : "Copy (\(selection.count))") {
                        if selection.isEmpty {
                            editMode = .inactive
                        } else {
                            copySelected()
                            selection.removeAll()
                            editMode = .inactive
                        }
                    }
                }
            } else {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu("More", systemImage: "ellipsis") {
                        Button("Select", systemImage: "checkmark.circle") {
                            editMode = .active
                        }
                        Divider()
                        Picker("Protocol", selection: $protocolFilter) {
                            ForEach(ProtocolFilter.allCases, id: \.self) { filter in
                                Text(filter.title).tag(filter)
                            }
                        }
                    }
                }
            }
        }
        .task(id: editMode) {
            guard editMode == .inactive else { return }
            selection.removeAll()
            while !Task.isCancelled {
                await requestsModel.poll()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private func copySelected() {
        let text = requestsModel.requests
            .filter { selection.contains($0.id) }
            .map(\.host)
            .joined(separator: "\n")
        UIPasteboard.general.string = text
    }

    // MARK: - Filtering

    private enum ProtocolFilter: CaseIterable {
        case all
        case tcp
        case udp
        case quic

        var title: LocalizedStringKey {
            switch self {
            case .all: "All"
            case .tcp: "TCP"
            case .udp: "UDP"
            case .quic: "QUIC"
            }
        }

        func matches(_ protocol: RequestsModel.Entry.`Protocol`) -> Bool {
            switch self {
            case .all: true
            case .tcp: `protocol` == .tcp
            case .udp: `protocol` == .udp
            case .quic: `protocol` == .quic
            }
        }
    }

    private func matches(_ entry: RequestsModel.Entry) -> Bool {
        guard protocolFilter.matches(entry.protocol) else { return false }
        guard !searchText.isEmpty else { return true }
        return entry.host.localizedStandardContains(searchText)
            || entry.ruleSetName?.localizedStandardContains(searchText) == true
    }

    // MARK: - Rows

    private func sectionHeader(_ title: LocalizedStringKey, count: Int) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text(count, format: .number)
                .monospacedDigit()
                .contentTransition(.numericText())
        }
    }

    private func row(for entry: RequestsModel.Entry) -> some View {
        RequestRow(entry: entry, detail: detailLine(for: entry))
            .contextMenu {
                Button("Copy Host", systemImage: "doc.on.doc") {
                    UIPasteboard.general.string = entry.host
                }
                if let suffix = DNSName.normalizedDomainSuffix(entry.host) {
                    let ruleSets = ruleSetStore.customRuleSets.filter { $0.subscriptionURL == nil }
                    if !ruleSets.isEmpty {
                        Menu {
                            ForEach(ruleSets) { ruleSet in
                                Button(ruleSet.name) { addDomainSuffix(suffix, to: ruleSet.id) }
                            }
                        } label: {
                            Label("Add to Rule Set", systemImage: "text.badge.plus")
                        }
                    }
                }
            }
    }

    private func addDomainSuffix(_ suffix: String, to ruleSetId: UUID) {
        guard let ruleSet = ruleSetStore.customRuleSet(for: ruleSetId),
              ruleSet.rules.count < CustomRoutingRuleSet.maxRuleCount,
              !ruleSet.rules.contains(where: { $0.type == .domainSuffix && $0.value.lowercased() == suffix })
        else { return }
        let rule = RoutingRule(type: .domainSuffix, value: suffix)
        operations.routingRuleSets.updateCustomRuleSet(ruleSetId, rules: ruleSet.rules + [rule])
    }

    private func detailLine(for entry: RequestsModel.Entry) -> String? {
        let outboundName = entry.routeTarget.outboundName(
            defaultRouteTarget: entry.defaultRouteTarget,
            configStore: configStore,
            chainStore: chainStore,
            selection: proxySelection
        )
        let parts = [outboundName, entry.ruleSetName].compactMap(\.self)
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

private struct RequestRow: View {
    let entry: RequestsModel.Entry
    let detail: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            stateIndicator
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text(verbatim: "\(entry.host):\(entry.port)")
                        .font(.system(size: 12).monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    timeLabel
                        .font(.system(size: 12).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                HStack(spacing: 4) {
                    if let protocolLabel {
                        TagBadge(text: protocolLabel, color: .green)
                    }
                    TagBadge(text: entry.routeTarget.tagText, color: entry.routeTarget.tagColor)
                    if let closeReason = entry.closeReason {
                        TagBadge(text: closeReason.tagText, color: closeReason.tagColor)
                    }
                    if let detail {
                        Text(detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }
                if showsMetrics {
                    HStack(spacing: 12) {
                        metric(Formatting.formatBytes(entry.bytesOut), systemImage: "arrow.up", imageColor: .cyan)
                        metric(Formatting.formatBytes(entry.bytesIn), systemImage: "arrow.down", imageColor: .blue)
                        if let duration {
                            metric(Formatting.formatDuration(duration), systemImage: "clock")
                        }
                    }
                }
                if entry.closeReason == .failed, let closeDetail = entry.closeDetail {
                    Text(closeDetail)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .lineLimit(2)
                }
            }
        }
    }

    private var isFailed: Bool {
        entry.closeReason == .failed
    }

    private var stateIndicator: some View {
        let (symbol, color, label): (String, Color, LocalizedStringKey) = switch entry.state {
        case .connecting: ("circle", .orange, "Connecting")
        case .established: ("circle.fill", .green, "Connected")
        case .closed: isFailed ? ("circle.fill", .red, "Failed") : ("circle.fill", .secondary, "Closed")
        }
        return Image(systemName: symbol)
            .font(.system(size: 8))
            .foregroundStyle(color)
            .accessibilityLabel(label)
    }

    @ViewBuilder
    private var timeLabel: some View {
        if entry.state == .closed {
            Text(entry.timestamp, format: .dateTime.hour().minute().second())
        } else {
            Text(entry.timestamp, style: .timer)
        }
    }

    private var protocolLabel: String? {
        switch entry.protocol {
        case .tcp: String(localized: "TCP")
        case .udp: String(localized: "UDP")
        case .quic: String(localized: "QUIC")
        case .unknown: nil
        }
    }

    private var showsMetrics: Bool {
        entry.state != .closed || entry.bytesIn > 0 || entry.bytesOut > 0
    }

    private var duration: TimeInterval? {
        guard let endedAt = entry.endedAt else { return nil }
        let duration = endedAt.timeIntervalSince(entry.timestamp)
        return duration >= 1 ? duration : nil
    }

    private func metric(_ text: String, systemImage: String, imageColor: Color = .secondary) -> some View {
        HStack(spacing: 2) {
            Image(systemName: systemImage)
                .font(.system(size: 10))
                .fontWeight(.semibold)
                .foregroundStyle(imageColor)
            Text(text)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .contentTransition(.numericText())
        }
    }
}

private extension TunnelRequestCloseReason {
    var tagText: String {
        switch self {
        case .failed: String(localized: "Failed")
        case .idleTimeout: String(localized: "Idle Timeout")
        case .pressure: String(localized: "Resource Limit")
        }
    }

    var tagColor: Color {
        switch self {
        case .failed: .red
        case .idleTimeout: .gray
        case .pressure: .orange
        }
    }
}
