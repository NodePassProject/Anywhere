//
//  ActivityMonitorView.swift
//  Anywhere
//
//  Created by NodePassProject on 12/10/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

enum ActivityMonitorTab: CaseIterable, Identifiable {
    case requests
    case logs

    var id: Self { self }

    var title: LocalizedStringKey {
        switch self {
        case .requests: "Requests"
        case .logs: "Logs"
        }
    }

    var symbol: String {
        switch self {
        case .requests: "mail"
        case .logs: "long.text.page.and.pencil"
        }
    }
}

struct ActivityMonitorView: View {
    @State private var requestsModel = RequestsModel()
    @State private var logsModel = LogsModel()
    @State private var tab = ActivityMonitorTab.requests
    @State private var selection = Set<UUID>()
    @State private var editMode: EditMode = .inactive
    @State private var searchText = ""

    var body: some View {
        Group {
            switch tab {
            case .requests:
                RequestsView(
                    requests: requestsModel.requests,
                    searchText: searchText,
                    selection: $selection
                )
            case .logs:
                LogsView(
                    logs: logsModel.logs,
                    searchText: searchText,
                    selection: $selection
                )
            }
        }
        .environment(\.editMode, $editMode)
        .navigationTitle("Activity Monitor")
        .searchable(text: $searchText)
        .toolbar {
            if editMode == .active {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(selection.isEmpty ? "Cancel" : "Copy (\(selection.count))") {
                        if !selection.isEmpty {
                            copySelected()
                            selection.removeAll()
                        }
                        editMode = .inactive
                    }
                }
            } else if #available(iOS 27.0, *),
                      !ProcessInfo.processInfo.isiOSAppOnMac /* Workaround */ {
                ToolbarOverflowMenu {
                    menuItems
                }
            } else {
                ToolbarItem {
                    Menu("More", systemImage: "ellipsis") {
                        menuItems
                    }
                }
            }
        }
        .task(id: polledTab) {
            guard let polledTab else { return }
            selection.removeAll()
            while !Task.isCancelled {
                switch polledTab {
                case .requests: await requestsModel.poll()
                case .logs: await logsModel.poll()
                }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private var polledTab: ActivityMonitorTab? {
        editMode == .inactive ? tab : nil
    }

    @ViewBuilder
    private var menuItems: some View {
        Picker("View", selection: $tab) {
            ForEach(ActivityMonitorTab.allCases) { tab in
                Label(tab.title, systemImage: tab.symbol).tag(tab)
            }
        }
        Divider()
        Button("Select", systemImage: "checkmark.circle") {
            editMode = .active
        }
    }

    private func copySelected() {
        let lines = switch tab {
        case .requests:
            requestsModel.requests
                .filter { selection.contains($0.id) }
                .map(\.host)
        case .logs:
            logsModel.logs
                .filter { selection.contains($0.id) }
                .map(\.formatted)
        }
        UIPasteboard.general.string = lines.joined(separator: "\n")
    }
}
