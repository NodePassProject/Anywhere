//
//  TVRouteAssignmentViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVRouteAssignmentViewController: TVSettingsViewController {
    private typealias Member = (id: UUID, name: String)

    private enum Policy {
        static let proxy = "PROXY"
        static let direct = "DIRECT"
        static let reject = "REJECT"
    }

    private let container: AppContainer
    private let selection: () -> String?
    private let assign: (String?) -> Void

    init(container: AppContainer, selection: @escaping () -> String?, assign: @escaping (String?) -> Void) {
        self.container = container
        self.selection = selection
        self.assign = assign
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Route To")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: TVRoutingViewController.symbol)
    }

    override var initialFocusIndexPath: IndexPath? {
        for (section, entry) in sections.enumerated() {
            for (row, item) in entry.items.enumerated() {
                switch item.kind {
                case .check(true, _), .choice(.some, _):
                    return IndexPath(row: row, section: section)
                default:
                    continue
                }
            }
        }
        return nil
    }

    override var sections: [TVSettingsSection] {
        let current = selection()
        var sections = [
            TVSettingsSection(id: "policies", items: [
                policy(String(localized: "Default"), id: nil, symbol: "diamond", current: current),
                policy(String(localized: "PROXY"), id: Policy.proxy, symbol: "circle.grid.2x1.right.filled", current: current),
                policy(String(localized: "DIRECT"), id: Policy.direct, symbol: "arrow.right", current: current),
                policy(String(localized: "REJECT"), id: Policy.reject, symbol: "slash.circle", current: current),
            ]),
        ]

        let serverGroups = container.groupStore.groups(of: .servers)
        let configurations = container.configurationStore.configurations
        let grouped = Set(serverGroups.flatMap(\.memberIds))
        let servers: [Member] = configurations
            .filter { $0.subscriptionId == nil && !grouped.contains($0.id) }
            .map { ($0.id, $0.name) }
        let chains: [Member] = container.chainStore.chains
            .filter { $0.listDisplayInfo(configurations: configurations).isValid }
            .map { ($0.id, $0.name) }

        var proxies: [TVSettingsItem] = []
        if !servers.isEmpty {
            proxies.append(choice(String(localized: "Servers"), id: "servers", symbol: "server.rack", members: servers, current: current))
        }
        if !chains.isEmpty {
            proxies.append(choice(
                String(localized: "Chains"),
                id: "chains",
                symbol: "point.bottomleft.forward.to.point.topright.scurvepath.fill",
                members: chains,
                current: current
            ))
        }
        if !proxies.isEmpty {
            sections.append(TVSettingsSection(id: "proxies", items: proxies))
        }

        let groups = serverGroups.compactMap { group -> TVSettingsItem? in
            let members: [Member] = group.memberIds.compactMap { id in
                configurations.first { $0.id == id }.map { ($0.id, $0.name) }
            }
            guard !members.isEmpty else { return nil }
            return choice(group.name, id: group.id.uuidString, symbol: "folder", members: members, current: current)
        }
        if !groups.isEmpty {
            sections.append(TVSettingsSection(String(localized: "Groups"), items: groups))
        }

        let subscriptions = container.subscriptionStore.subscriptions.compactMap { subscription -> TVSettingsItem? in
            let members: [Member] = configurations
                .filter { $0.subscriptionId == subscription.id }
                .map { ($0.id, $0.name) }
            guard !members.isEmpty else { return nil }
            return choice(subscription.name, id: subscription.id.uuidString, symbol: "globe", members: members, current: current)
        }
        if !subscriptions.isEmpty {
            sections.append(TVSettingsSection(String(localized: "Subscriptions"), items: subscriptions))
        }
        return sections
    }

    // MARK: - Items

    private func policy(_ title: String, id: String?, symbol: String, current: String?) -> TVSettingsItem {
        .check(title, id: id ?? "DEFAULT", symbol: symbol, isSelected: current == id) { [weak self] in
            self?.assign(id)
            self?.navigationController?.popViewController(animated: true)
        }
    }

    private func choice(_ title: String, id: String, symbol: String, members: [Member], current: String?) -> TVSettingsItem {
        .choice(
            title,
            id: id,
            symbol: symbol,
            options: members.map { (value: $0.id.uuidString, title: $0.name, summary: String?.none) },
            selection: current ?? ""
        ) { [weak self] configurationId in
            self?.assign(configurationId)
        }
    }

    // MARK: - Titles

    static func title(for configurationId: String?, in container: AppContainer) -> String {
        switch configurationId {
        case Policy.proxy:
            return String(localized: "PROXY")
        case Policy.direct:
            return String(localized: "DIRECT")
        case Policy.reject:
            return String(localized: "REJECT")
        default:
            if let configuration = container.configurationStore.configurations.first(where: { $0.id.uuidString == configurationId }) {
                return configuration.name
            }
            if let chain = container.chainStore.chains.first(where: { $0.id.uuidString == configurationId }) {
                return chain.name
            }
            return String(localized: "Default")
        }
    }
}
