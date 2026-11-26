//
//  TVRoutingRuleSetViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVRoutingRuleSetViewController: TVSettingsViewController {
    private let container: AppContainer
    private let ruleSetId: UUID
    private lazy var operations = Operations(container: container)
    private var updateState = TVSettingsActionState.idle {
        didSet { setNeedsUpdateProperties() }
    }

    private var ruleSet: CustomRoutingRuleSet? {
        container.routingRuleSetStore.customRuleSet(for: ruleSetId)
    }

    private var assignment: String? {
        container.routingRuleSetStore.ruleSets.first { $0.id == ruleSetId.uuidString }?.assignedConfigurationId
    }

    init(container: AppContainer, ruleSetId: UUID) {
        self.container = container
        self.ruleSetId = ruleSetId
        super.init(nibName: nil, bundle: nil)
        title = ruleSet?.name ?? String(localized: "Rule Set")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: TVRoutingViewController.symbol)
    }

    override var sections: [TVSettingsSection] {
        guard let ruleSet else { return [] }
        let container = container
        var sections = [
            TVSettingsSection(id: "routing", items: [
                .page(
                    String(localized: "Route To"),
                    value: TVRouteAssignmentViewController.title(for: assignment, in: container)
                ) { [weak self] in
                    TVRouteAssignmentViewController(
                        container: container,
                        selection: { self?.assignment },
                        assign: { self?.setAssignment($0) }
                    )
                },
                .value(String(localized: "Rules"), value: ruleSet.rules.count.formatted()),
            ]),
        ]
        if let url = ruleSet.subscriptionURL {
            sections.append(TVSettingsSection(String(localized: "Subscription"), items: [
                .value(url.absoluteString, id: "url"),
                .action(String(localized: "Update"), state: updateState) { [weak self] in
                    self?.update()
                },
            ]))
        }
        sections.append(TVSettingsSection(id: "delete", items: [
            .action(String(localized: "Delete")) { [weak self] in
                self?.delete()
            },
        ]))
        return sections
    }

    // MARK: - Actions

    private func setAssignment(_ configurationId: String?) {
        guard let ruleSet = container.routingRuleSetStore.ruleSets.first(where: { $0.id == ruleSetId.uuidString }) else { return }
        operations.routingRuleSets.updateAssignment(ruleSet, configurationId: configurationId)
    }

    private func update() {
        guard updateState != .running else { return }
        updateState = .running
        Task {
            do {
                try await operations.routingRuleSets.refresh(ruleSetId)
                updateState = .succeeded
                try? await Task.sleep(for: .seconds(2))
                updateState = .idle
            } catch {
                updateState = .idle
                presentAlert(title: String(localized: "Update Failed"), message: error.localizedDescription)
            }
        }
    }

    private func delete() {
        operations.routingRuleSets.removeCustomRuleSet(ruleSetId)
        navigationController?.popViewController(animated: true)
    }
}
