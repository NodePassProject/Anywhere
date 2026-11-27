//
//  TVProxyListViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 3/19/26.
//

import UIKit
import AnywhereCore
import AnywhereData

private nonisolated enum ProxySectionID: Hashable {
    case standalone
    case subscription(UUID)
}

class TVProxyListViewController: TVCardGridViewController {
    private let container: AppContainer
    private lazy var operations = Operations(container: container)
    private let coordinator: ProxyRowCoordinator
    private var dataSource: UICollectionViewDiffableDataSource<ProxySectionID, UUID>!
    private var hasApplied = false

    private var collapsedSubscriptions = Set<UUID>()
    private var updatingSubscriptionIds = Set<UUID>()

    private lazy var importer: TVProxyImporter = {
        let importer = TVProxyImporter(container: container, presenter: self)
        importer.onImport = { [weak self] configuration in
            self?.pendingFocusID = configuration.id
        }
        return importer
    }()
    private var addItem = UIBarButtonItem()
    private var testAllItem = UIBarButtonItem()
    private lazy var importingItem: UIBarButtonItem = {
        let indicator = UIActivityIndicatorView(style: .medium)
        indicator.color = .label
        indicator.startAnimating()
        return UIBarButtonItem(customView: indicator)
    }()
    private var showsImportActivity = false
    private var pendingFocusID: UUID?

    init(container: AppContainer) {
        self.container = container
        self.coordinator = ProxyRowCoordinator(
            configurationStore: container.configurationStore,
            selection: container.selection,
            latency: container.latency
        )
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()
        title = String(localized: "Proxies")

        collectionView.register(TVProxyCell.self, forCellWithReuseIdentifier: TVProxyCell.reuseIdentifier)
        collectionView.register(
            TVSubscriptionHeaderView.self,
            forSupplementaryViewOfKind: UICollectionView.elementKindSectionHeader,
            withReuseIdentifier: TVSubscriptionHeaderView.reuseIdentifier
        )

        addItem = UIBarButtonItem(barButtonSystemItem: .add, target: self, action: #selector(addTapped))
        addItem.tintColor = .label

        let testAllImageConfiguration = UIImage.SymbolConfiguration(pointSize: 40, weight: .medium)
        let testAllImage = UIImage(systemName: "gauge.with.dots.needle.67percent", withConfiguration: testAllImageConfiguration)
        testAllItem = UIBarButtonItem(image: testAllImage, style: .plain, target: self, action: #selector(testAllTapped))
        testAllItem.tintColor = .label
        testAllItem.accessibilityLabel = String(localized: "Test Latency")

        navigationItem.rightBarButtonItems = [addItem, testAllItem]

        configureDataSource()
    }

    override func updateProperties() {
        super.updateProperties()
        applySnapshot()
        updateImportActivity()
    }

    // MARK: - Grid

    override var initialFocusIndexPath: IndexPath? {
        guard container.selection.selectedChainId == nil,
              let id = container.selection.selectedConfiguration?.id else { return nil }
        return dataSource.indexPath(for: id)
    }

    override func hasHeader(inSection section: Int) -> Bool {
        if case .subscription? = dataSource?.sectionIdentifier(for: section) { return true }
        return false
    }

    override func loadContentIfNeeded() {
        guard !hasApplied else { return }
        applySnapshot()
    }

    // MARK: - Data Source

    private func configureDataSource() {
        dataSource = UICollectionViewDiffableDataSource<ProxySectionID, UUID>(collectionView: collectionView) { [coordinator] collectionView, indexPath, id in
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: TVProxyCell.reuseIdentifier, for: indexPath) as! TVProxyCell
            guard let model = coordinator.model(for: id) else { return cell }
            cell.configurationUpdateHandler = { cell, _ in
                (cell as? TVProxyCell)?.configure(model)
            }
            return cell
        }
        dataSource.supplementaryViewProvider = { [weak self] collectionView, kind, indexPath in
            let header = collectionView.dequeueReusableSupplementaryView(
                ofKind: kind,
                withReuseIdentifier: TVSubscriptionHeaderView.reuseIdentifier,
                for: indexPath
            ) as! TVSubscriptionHeaderView
            if let self,
               case .subscription(let subscriptionID)? = dataSource.sectionIdentifier(for: indexPath.section),
               let subscription = subscription(subscriptionID) {
                configureHeader(header, subscription: subscription)
            }
            return header
        }
    }

    private func applySnapshot() {
        let models = coordinator.models
        var snapshot = NSDiffableDataSourceSnapshot<ProxySectionID, UUID>()

        let standalone = models.filter { $0.subscriptionId == nil }
        if !standalone.isEmpty {
            snapshot.appendSections([.standalone])
            snapshot.appendItems(standalone.map(\.id), toSection: .standalone)
        }
        for subscription in container.subscriptionStore.subscriptions {
            let items = models.filter { $0.subscriptionId == subscription.id }
            guard !items.isEmpty else { continue }
            snapshot.appendSections([.subscription(subscription.id)])
            let ids = collapsedSubscriptions.contains(subscription.id) ? [] : items.map(\.id)
            snapshot.appendItems(ids, toSection: .subscription(subscription.id))
        }

        let animate = hasApplied
        hasApplied = true
        dataSource.apply(snapshot, animatingDifferences: animate) { [weak self] in
            self?.refreshVisibleHeaders()
            self?.focusPendingItem()
        }
        emptyMessage = models.isEmpty ? String(localized: "No Proxies") : nil
    }

    // MARK: - Section Headers

    private func configureHeader(_ header: TVSubscriptionHeaderView, subscription: Subscription) {
        header.onCollapse = { [weak self] in self?.toggleCollapse(subscription) }
        header.onEdit = { [weak self] in self?.presentRenameAlert(for: subscription) }
        header.onUpdate = { [weak self] in self?.updateSubscriptions([subscription]) }
        header.onDelete = { [weak self] in self?.operations.subscriptions.delete(subscription) }
        header.configure(
            name: subscription.name,
            isCollapsed: collapsedSubscriptions.contains(subscription.id),
            isUpdating: updatingSubscriptionIds.contains(subscription.id)
        )
    }

    private func refreshVisibleHeaders() {
        let kind = UICollectionView.elementKindSectionHeader
        for indexPath in collectionView.indexPathsForVisibleSupplementaryElements(ofKind: kind) {
            guard case .subscription(let subscriptionID)? = dataSource.sectionIdentifier(for: indexPath.section),
                  let header = collectionView.supplementaryView(forElementKind: kind, at: indexPath) as? TVSubscriptionHeaderView,
                  let subscription = subscription(subscriptionID) else { continue }
            configureHeader(header, subscription: subscription)
        }
    }

    private func subscription(_ id: UUID) -> Subscription? {
        container.subscriptionStore.subscriptions.first { $0.id == id }
    }

    // MARK: - Focus

    private func focusPendingItem() {
        guard let id = pendingFocusID, let indexPath = dataSource.indexPath(for: id) else { return }
        pendingFocusID = nil
        focusItem(at: indexPath)
    }

    // MARK: - Selection

    func collectionView(_ collectionView: UICollectionView, didSelectItemAt indexPath: IndexPath) {
        guard let configuration = configuration(at: indexPath) else { return }
        operations.selection.select(configuration)
    }

    private func configuration(at indexPath: IndexPath) -> ProxyConfiguration? {
        guard let id = dataSource.itemIdentifier(for: indexPath) else { return nil }
        return container.configurationStore.configurations.first { $0.id == id }
    }

    // MARK: - Context Menu

    func collectionView(_ collectionView: UICollectionView, contextMenuConfigurationForItemsAt indexPaths: [IndexPath], point: CGPoint) -> UIContextMenuConfiguration? {
        guard let indexPath = indexPaths.first, let configuration = configuration(at: indexPath) else { return nil }

        return UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
            guard let self else { return nil }

            var actions: [UIAction] = []

            actions.append(UIAction(title: String(localized: "Test Latency"), image: UIImage(systemName: "gauge.with.dots.needle.67percent")) { _ in
                self.operations.latency.test(configuration)
            })

            actions.append(UIAction(title: String(localized: "Edit"), image: UIImage(systemName: "pencil")) { _ in
                self.presentEditor(for: configuration)
            })

            actions.append(UIAction(title: String(localized: "Delete"), image: UIImage(systemName: "trash"), attributes: .destructive) { _ in
                self.operations.configurations.delete(configuration)
            })

            return UIMenu(children: actions)
        }
    }

    // MARK: - Actions

    @objc private func addTapped() {
        importer.begin()
    }

    private func updateImportActivity() {
        let isImporting = importer.isImporting
        guard isImporting != showsImportActivity else { return }
        showsImportActivity = isImporting
        navigationItem.rightBarButtonItems = [isImporting ? importingItem : addItem, testAllItem]
        (parent as? TVProxiesPageViewController)?.reloadBarButtonItems()
    }

    @objc private func testAllTapped() {
        let liveSubscriptionIds = Set(container.subscriptionStore.subscriptions.map(\.id))
        let visible = container.configurationStore.configurations.filter { configuration in
            guard let subId = configuration.subscriptionId else { return true }
            return liveSubscriptionIds.contains(subId) && !collapsedSubscriptions.contains(subId)
        }
        operations.latency.testAll(visible)
    }

    private func toggleCollapse(_ subscription: Subscription) {
        let id = subscription.id
        if collapsedSubscriptions.contains(id) {
            collapsedSubscriptions.remove(id)
        } else {
            collapsedSubscriptions.insert(id)
        }
        applySnapshot()
        refreshVisibleHeaders()
    }

    private func presentEditor(for configuration: ProxyConfiguration) {
        let editor = TVProxyEditorViewController(configuration: configuration) { [weak self] updated in
            self?.operations.configurations.update(updated)
        }
        let nav = UINavigationController(rootViewController: editor)
        nav.modalPresentationStyle = .fullScreen
        present(nav, animated: true)
    }

    func updateAllSubscriptions() {
        updateSubscriptions(container.subscriptionStore.subscriptions)
    }

    private func updateSubscriptions(_ subscriptions: [Subscription]) {
        let pending = subscriptions.filter { !updatingSubscriptionIds.contains($0.id) }
        guard !pending.isEmpty else { return }
        updatingSubscriptionIds.formUnion(pending.map(\.id))
        refreshVisibleHeaders()
        Task {
            var failures: [String] = []
            for subscription in pending {
                do {
                    try await operations.subscriptions.refresh(subscription)
                } catch {
                    failures.append("\(subscription.name): \(error.localizedDescription)")
                }
                updatingSubscriptionIds.remove(subscription.id)
                refreshVisibleHeaders()
            }
            if !failures.isEmpty {
                let alert = UIAlertController(title: String(localized: "Update Failed"), message: failures.joined(separator: "\n"), preferredStyle: .alert)
                alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .cancel))
                present(alert, animated: true)
            }
        }
    }

    private func presentRenameAlert(for subscription: Subscription) {
        let alert = UIAlertController(title: String(localized: "Rename"), message: nil, preferredStyle: .alert)
        alert.addTextField { $0.text = subscription.name }
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
        alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .default) { [weak self] _ in
            if let name = alert.textFields?.first?.text, !name.isEmpty {
                self?.operations.subscriptions.rename(subscription, to: name)
            }
        })
        present(alert, animated: true)
    }
}
