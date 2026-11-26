//
//  TVRoutingViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVRoutingViewController: TVSettingsViewController {
    static let symbol = "arrow.triangle.branch"

    private let container: AppContainer
    private lazy var operations = Operations(container: container)
    private var isSubscribing = false {
        didSet { setNeedsUpdateProperties() }
    }

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Routing")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: Self.symbol)
    }

    override var sections: [TVSettingsSection] {
        let ruleSets = container.routingRuleSetStore.customRuleSets
        var sections = [TVSettingsSection(id: "countryBypass", items: [countryBypassItem])]
        if !ruleSets.isEmpty {
            sections.append(TVSettingsSection(id: "ruleSets", items: ruleSets.map(item(for:))))
        }
        sections.append(TVSettingsSection(id: "subscribe", items: [subscribeItem]))
        return sections
    }

    // MARK: - Country Bypass

    private var countryBypassItem: TVSettingsItem {
        let disable = [(value: "", title: String(localized: "Disable"), summary: String?.none)]
        let countries = CountryBypassCatalog.shared.supportedCountryCodes.map { code in
            (value: code, title: Self.countryLabel(for: code), summary: String?.none)
        }
        return .choice(
            String(localized: "Country Bypass"),
            symbol: "globe.americas.fill",
            summary: String(localized: "Route traffic to your home country directly."),
            options: disable + countries,
            selection: container.routingRuleSetStore.bypassCountryCode
        ) { [weak self] code in
            self?.operations.routingRuleSets.setBypassCountryCode(code)
        }
    }

    private static func countryLabel(for code: String) -> String {
        let flag = String(code.unicodeScalars.compactMap { UnicodeScalar(127397 + $0.value) }.map(Character.init))
        let name = Locale.current.localizedString(forRegionCode: code) ?? code
        return "\(flag) \(name)"
    }

    // MARK: - Rule Sets

    private func item(for ruleSet: CustomRoutingRuleSet) -> TVSettingsItem {
        let container = container
        let id = ruleSet.id
        let assignment = container.routingRuleSetStore.ruleSets.first { $0.id == id.uuidString }?.assignedConfigurationId
        return .page(
            ruleSet.name,
            id: id.uuidString,
            value: TVRouteAssignmentViewController.title(for: assignment, in: container)
        ) {
            TVRoutingRuleSetViewController(container: container, ruleSetId: id)
        }
    }

    // MARK: - Subscribe

    private var subscribeItem: TVSettingsItem {
        let title = String(localized: "Subscribe Rule Set")
        guard !isSubscribing else {
            return .action(title, id: "subscribe", symbol: "link", state: .running) {}
        }
        return .text(
            title,
            id: "subscribe",
            symbol: "link",
            value: "",
            input: TVSettingsTextInput(placeholder: String(localized: "Anywhere Routing Rule Set URL"), keyboardType: .URL)
        ) { [weak self] text in
            self?.subscribe(to: text)
        }
    }

    private func subscribe(to rawValue: String) {
        guard !isSubscribing, !rawValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        guard let url = CustomRoutingRuleSet.validSubscriptionURL(from: rawValue) else {
            presentSubscriptionFailure(String(localized: "Invalid Anywhere Routing Rule Set URL."))
            return
        }
        isSubscribing = true
        Task {
            do {
                let (ruleSet, assignment) = try await Self.fetchRuleSet(from: url)
                operations.routingRuleSets.addCustomRuleSet(ruleSet, initialAssignment: assignment)
                isSubscribing = false
            } catch {
                isSubscribing = false
                presentSubscriptionFailure(error.localizedDescription)
            }
        }
    }

    private static func fetchRuleSet(from url: URL) async throws -> (ruleSet: CustomRoutingRuleSet, assignment: String?) {
        let (data, response) = try await URLSession.shared.data(from: url)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw CustomRoutingRuleSetRefreshError.invalidStatusCode(http.statusCode)
        }
        guard let body = String(data: data, encoding: .utf8) else {
            throw CustomRoutingRuleSetRefreshError.undecodableBody
        }
        let parsed = RoutingRuleSetParser.parse(body)
        guard parsed.rules.count <= CustomRoutingRuleSet.maxRuleCount else {
            throw CustomRoutingRuleSetRefreshError.tooManyRules
        }
        let fallbackName = url.deletingPathExtension().lastPathComponent
        let name = parsed.name.isEmpty ? (fallbackName.isEmpty ? "Subscription" : fallbackName) : parsed.name
        let ruleSet = CustomRoutingRuleSet(
            name: name,
            rules: parsed.rules,
            subscriptionURL: url,
            iconLight: parsed.iconLight,
            iconDark: parsed.iconDark
        )
        return (ruleSet, parsed.routing.assignmentId)
    }

    private func presentSubscriptionFailure(_ message: String) {
        presentAlert(title: String(localized: "Subscription Failed"), message: message)
    }
}
