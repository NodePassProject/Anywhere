//
//  TVSettingsViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

private nonisolated struct TVSettingsItemID: Hashable {
    let section: String
    let item: String
}

private final class TVSettingsDataSource: UITableViewDiffableDataSource<String, TVSettingsItemID> {
    var titleProvider: ((Int) -> String?)?
    var canDeleteProvider: ((IndexPath) -> Bool)?
    var deleteHandler: ((IndexPath) -> Void)?

    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        titleProvider?(section)
    }

    override func tableView(_ tableView: UITableView, canEditRowAt indexPath: IndexPath) -> Bool {
        canDeleteProvider?(indexPath) ?? false
    }

    override func tableView(_ tableView: UITableView, commit editingStyle: UITableViewCell.EditingStyle, forRowAt indexPath: IndexPath) {
        guard editingStyle == .delete else { return }
        deleteHandler?(indexPath)
    }
}

class TVSettingsViewController: UIViewController, UITableViewDelegate, UITextFieldDelegate {
    private final class InputField: UITextField {
        override var canBecomeFocused: Bool { false }
    }

    private enum Metrics {
        static let tableLeadingFromCenter: CGFloat = 100
        static let tableTrailingMargin: CGFloat = 80
        static let tableTop: CGFloat = 154
    }

    var sections: [TVSettingsSection] { [] }

    var previewImage: UIImage? { nil }

    var initialFocusIndexPath: IndexPath? { nil }

    private let tableView = UITableView(frame: .zero, style: .grouped)
    private let inputField = InputField()
    private var dataSource: TVSettingsDataSource?
    private var renderedSections: [TVSettingsSection] = []
    private var focusedItemID: TVSettingsItemID?
    private var pendingTextCommit: ((String) -> Void)?
    private var committedText: String?

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()

        tableView.translatesAutoresizingMaskIntoConstraints = false
        tableView.delegate = self
        tableView.remembersLastFocusedIndexPath = true
        tableView.allowsSelectionDuringEditing = true
        tableView.contentInsetAdjustmentBehavior = .never
        tableView.insetsLayoutMarginsFromSafeArea = false
        tableView.directionalLayoutMargins = NSDirectionalEdgeInsets(top: 0, leading: 0, bottom: 0, trailing: Metrics.tableTrailingMargin)
        tableView.register(TVSettingsCell.self, forCellReuseIdentifier: TVSettingsCell.reuseIdentifier)
        view.addSubview(tableView)

        inputField.delegate = self
        inputField.alpha = 0
        inputField.autocorrectionType = .no
        inputField.autocapitalizationType = .none
        inputField.returnKeyType = .done
        view.addSubview(inputField)

        NSLayoutConstraint.activate([
            tableView.leadingAnchor.constraint(equalTo: view.centerXAnchor, constant: Metrics.tableLeadingFromCenter),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.topAnchor.constraint(equalTo: view.topAnchor, constant: Metrics.tableTop),
            tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        let dataSource = TVSettingsDataSource(tableView: tableView) { [weak self] tableView, indexPath, _ in
            let cell = tableView.dequeueReusableCell(withIdentifier: TVSettingsCell.reuseIdentifier, for: indexPath)
            if let item = self?.item(at: indexPath) {
                (cell as? TVSettingsCell)?.configure(with: item)
            }
            return cell
        }
        dataSource.defaultRowAnimation = .fade
        dataSource.titleProvider = { [weak self] section in
            guard let self, renderedSections.indices.contains(section) else { return nil }
            return renderedSections[section].title
        }
        dataSource.canDeleteProvider = { [weak self] indexPath in
            self?.item(at: indexPath)?.delete != nil
        }
        dataSource.deleteHandler = { [weak self] indexPath in
            self?.item(at: indexPath)?.delete?()
            self?.setNeedsUpdateProperties()
        }
        self.dataSource = dataSource
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        setNeedsUpdateProperties()
        updatePreview()
    }

    override func updateProperties() {
        super.updateProperties()
        render()
        updatePreview()
    }

    // MARK: - Rendering

    private func render() {
        guard let dataSource else { return }
        let sections = sections
        renderedSections = sections

        let isEditing = sections.contains { $0.items.contains { $0.delete != nil } }
        if tableView.isEditing != isEditing {
            tableView.setEditing(isEditing, animated: false)
        }

        let previous = Set(dataSource.snapshot().itemIdentifiers)
        var snapshot = NSDiffableDataSourceSnapshot<String, TVSettingsItemID>()
        for (index, section) in sections.enumerated() {
            let sectionID = sectionID(for: section, at: index)
            snapshot.appendSections([sectionID])
            snapshot.appendItems(section.items.map { TVSettingsItemID(section: sectionID, item: $0.id) }, toSection: sectionID)
        }
        snapshot.reconfigureItems(snapshot.itemIdentifiers.filter(previous.contains))
        dataSource.apply(snapshot, animatingDifferences: view.window != nil && !previous.isEmpty)
    }

    private func sectionID(for section: TVSettingsSection, at index: Int) -> String {
        section.id ?? section.title ?? "section-\(index)"
    }

    private func item(at indexPath: IndexPath) -> TVSettingsItem? {
        guard renderedSections.indices.contains(indexPath.section) else { return nil }
        let items = renderedSections[indexPath.section].items
        guard items.indices.contains(indexPath.row) else { return nil }
        return items[indexPath.row]
    }

    private func item(for id: TVSettingsItemID) -> TVSettingsItem? {
        for (index, section) in renderedSections.enumerated() where sectionID(for: section, at: index) == id.section {
            return section.items.first { $0.id == id.item }
        }
        return nil
    }

    private func updatePreview() {
        guard isViewLoaded, navigationController?.topViewController === self else { return }
        let item = focusedItemID.flatMap(item(for:))
        let image = item?.symbol.flatMap { UIImage(systemName: $0) } ?? previewImage
        settingsSplitViewController?.setPreview(image: image, summary: item?.summary)
    }

    // MARK: - Focus

    func tableView(_ tableView: UITableView, canFocusRowAt indexPath: IndexPath) -> Bool {
        item(at: indexPath)?.isEnabled ?? false
    }

    func indexPathForPreferredFocusedView(in tableView: UITableView) -> IndexPath? {
        focusedItemID.flatMap { dataSource?.indexPath(for: $0) } ?? initialFocusIndexPath
    }

    func tableView(_ tableView: UITableView, didUpdateFocusIn context: UITableViewFocusUpdateContext, with coordinator: UIFocusAnimationCoordinator) {
        guard let indexPath = context.nextFocusedIndexPath else { return }
        focusedItemID = dataSource?.itemIdentifier(for: indexPath)
        updatePreview()
    }

    // MARK: - Editing

    func tableView(_ tableView: UITableView, editingStyleForRowAt indexPath: IndexPath) -> UITableViewCell.EditingStyle {
        item(at: indexPath)?.delete == nil ? .none : .delete
    }

    func tableView(_ tableView: UITableView, shouldIndentWhileEditingRowAt indexPath: IndexPath) -> Bool {
        false
    }

    // MARK: - Selection

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: false)
        guard let item = item(at: indexPath), item.isEnabled else { return }

        switch item.kind {
        case .toggle(let isOn, let set):
            set(!isOn)
        case .choice(_, let options):
            let controller = TVSettingsChoiceViewController(
                title: item.title,
                options: options,
                previewImage: item.symbol.flatMap { UIImage(systemName: $0) } ?? previewImage
            )
            navigationController?.pushViewController(controller, animated: true)
        case .check(_, let select):
            select()
        case .text(let value, let input, let set):
            beginTextInput(title: item.title, value: value, input: input, set: set)
        case .page(_, let make):
            navigationController?.pushViewController(make(), animated: true)
        case .action(_, let perform):
            perform()
        case .value:
            break
        }
        setNeedsUpdateProperties()
    }

    // MARK: - Alerts

    func presentAlert(title: String, message: String) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .cancel))
        present(alert, animated: true)
    }

    // MARK: - Text Input

    private func beginTextInput(title: String, value: String, input: TVSettingsTextInput, set: @escaping (String) -> Void) {
        pendingTextCommit = set
        inputField.text = value
        inputField.placeholder = input.placeholder ?? title
        inputField.keyboardType = input.keyboardType
        inputField.isSecureTextEntry = input.isSecure
        inputField.becomeFirstResponder()
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        committedText = textField.text ?? ""
        textField.resignFirstResponder()
        return true
    }

    func textFieldDidEndEditing(_ textField: UITextField) {
        let commit = pendingTextCommit
        let text = committedText
        pendingTextCommit = nil
        committedText = nil
        guard let commit, let text else { return }
        performAfterKeyboardDismissal { [weak self] in
            commit(text)
            self?.setNeedsUpdateProperties()
        }
    }

    private func performAfterKeyboardDismissal(_ work: @escaping () -> Void) {
        guard let coordinator = presentedViewController?.transitionCoordinator else {
            work()
            return
        }
        coordinator.animate(alongsideTransition: nil) { _ in
            work()
        }
    }
}
