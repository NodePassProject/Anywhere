//
//  TVDataViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 8/27/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVDataViewController: TVSettingsViewController {
    private enum SubscribedItem {
        case proxies(Subscription)
        case routingRuleSet(CustomRoutingRuleSet)
        case mitmRuleSet(MITMRuleSet)
        case module(Module)

        var name: String {
            switch self {
            case .proxies(let subscription): subscription.name
            case .routingRuleSet(let ruleSet): ruleSet.name
            case .mitmRuleSet(let ruleSet): ruleSet.name
            case .module(let module): module.name
            }
        }

        func refresh(using operations: Operations) async throws {
            switch self {
            case .proxies(let subscription):
                try await operations.subscriptions.refresh(subscription)
            case .routingRuleSet(let ruleSet):
                try await operations.routingRuleSets.refresh(ruleSet.id)
            case .mitmRuleSet(let ruleSet):
                try await operations.mitmRuleSets.refresh(id: ruleSet.id)
            case .module(let module):
                try await operations.modules.refresh(id: module.id)
            }
        }
    }

    private let container: AppContainer
    private lazy var operations = Operations(container: container)
    private var updateState = TVSettingsActionState.idle {
        didSet { setNeedsUpdateProperties() }
    }

    private var subscribedItems: [SubscribedItem] {
        container.subscriptionStore.subscriptions.map(SubscribedItem.proxies)
            + container.routingRuleSetStore.customRuleSets.filter { $0.subscriptionURL != nil }.map(SubscribedItem.routingRuleSet)
            + container.mitmRuleSetStore.ruleSets.filter { $0.subscriptionURL != nil }.map(SubscribedItem.mitmRuleSet)
            + container.moduleStore.modules.filter(\.isSubscribed).map(SubscribedItem.module)
    }

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Data")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "cylinder.split.1x2.fill")
    }

    override var sections: [TVSettingsSection] {
        [
            TVSettingsSection(items: [
                .toggle(
                    String(localized: "iCloud Sync"),
                    symbol: "icloud.fill",
                    summary: String(localized: "Sync your data across your devices with iCloud."),
                    isOn: AWCore.getICloudSyncEnabled()
                ) { newValue in
                    AWCore.setICloudSyncEnabled(newValue)
                    Task { await CloudSync.shared.syncEnabledDidChange() }
                },
            ]),
            TVSettingsSection(items: [
                .action(
                    String(localized: "Update All Subscriptions"),
                    summary: String(localized: "Re-fetches every proxy subscription, subscribed rule set, and subscribed module."),
                    state: updateState,
                    isEnabled: !subscribedItems.isEmpty
                ) { [weak self] in
                    self?.updateAllSubscriptions()
                },
            ]),
        ]
    }

    // MARK: - Subscriptions

    private func updateAllSubscriptions() {
        guard updateState != .running else { return }
        let items = subscribedItems
        guard !items.isEmpty else { return }
        let operations = operations
        updateState = .running
        Task {
            var failures: [String] = []
            await withTaskGroup(of: String?.self) { group in
                for item in items {
                    let name = item.name
                    group.addTask {
                        do {
                            try await item.refresh(using: operations)
                            return nil
                        } catch {
                            return "\(name): \(error.localizedDescription)"
                        }
                    }
                }
                for await failure in group {
                    if let failure {
                        failures.append(failure)
                    }
                }
            }
            if failures.isEmpty {
                updateState = .succeeded
                try? await Task.sleep(for: .seconds(2))
                updateState = .idle
            } else {
                updateState = .idle
                presentUpdateFailure(failures.joined(separator: "\n"))
            }
        }
    }

    private func presentUpdateFailure(_ message: String) {
        let alert = UIAlertController(title: String(localized: "Update Failed"), message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .cancel))
        present(alert, animated: true)
    }
}
