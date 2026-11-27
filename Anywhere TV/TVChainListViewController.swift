//
//  TVChainListViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 3/19/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVChainListViewController: TVCardGridViewController {
    private let container: AppContainer
    private lazy var operations = Operations(container: container)
    private let coordinator: ChainRowCoordinator
    private var dataSource: UICollectionViewDiffableDataSource<Int, UUID>!
    private var hasApplied = false

    init(container: AppContainer) {
        self.container = container
        self.coordinator = ChainRowCoordinator(
            chainStore: container.chainStore,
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
        title = String(localized: "Chains")
        collectionView.register(TVChainCell.self, forCellWithReuseIdentifier: TVChainCell.reuseIdentifier)

        let addButton = UIBarButtonItem(barButtonSystemItem: .add, target: self, action: #selector(addTapped))
        addButton.tintColor = .label

        let testAllImageConfiguration = UIImage.SymbolConfiguration(pointSize: 40, weight: .medium)
        let testAllImage = UIImage(systemName: "gauge.with.dots.needle.67percent", withConfiguration: testAllImageConfiguration)
        let testAllButton = UIBarButtonItem(image: testAllImage, style: .plain, target: self, action: #selector(testAllTapped))
        testAllButton.tintColor = .label
        testAllButton.accessibilityLabel = String(localized: "Test Latency")

        navigationItem.rightBarButtonItems = [addButton, testAllButton]

        configureDataSource()
    }
    
    override func updateProperties() {
        super.updateProperties()
        applySnapshot()
    }

    // MARK: - Grid

    override var cardHeight: CGFloat { 164 }

    override var initialFocusIndexPath: IndexPath? {
        guard let id = container.selection.selectedChainId else { return nil }
        return dataSource.indexPath(for: id)
    }

    override func loadContentIfNeeded() {
        guard !hasApplied else { return }
        applySnapshot()
    }

    // MARK: - Data Source

    private func configureDataSource() {
        dataSource = UICollectionViewDiffableDataSource<Int, UUID>(collectionView: collectionView) { [coordinator] collectionView, indexPath, id in
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: TVChainCell.reuseIdentifier, for: indexPath) as! TVChainCell
            guard let model = coordinator.model(for: id) else { return cell }
            cell.configurationUpdateHandler = { cell, _ in
                (cell as? TVChainCell)?.configure(model)
            }
            return cell
        }
    }

    private func applySnapshot() {
        let models = coordinator.models
        var snapshot = NSDiffableDataSourceSnapshot<Int, UUID>()
        snapshot.appendSections([0])
        snapshot.appendItems(models.map(\.id), toSection: 0)
        let animate = hasApplied
        hasApplied = true
        dataSource.apply(snapshot, animatingDifferences: animate)
        emptyMessage = models.isEmpty ? String(localized: "No Chains") : nil
    }

    // MARK: - Selection

    func collectionView(_ collectionView: UICollectionView, didSelectItemAt indexPath: IndexPath) {
        guard let id = dataSource.itemIdentifier(for: indexPath), let chain = chain(id) else { return }
        let configurations = container.configurationStore.configurations
        let proxies = chain.resolveProxies(from: configurations)
        if proxies.count == chain.proxyIds.count && proxies.count >= 2 {
            operations.selection.selectChain(chain, configurations: configurations)
        }
    }

    // MARK: - Context Menu

    func collectionView(_ collectionView: UICollectionView, contextMenuConfigurationForItemsAt indexPaths: [IndexPath], point: CGPoint) -> UIContextMenuConfiguration? {
        guard let indexPath = indexPaths.first,
              let id = dataSource.itemIdentifier(for: indexPath),
              let chain = chain(id) else { return nil }
        let configurations = container.configurationStore.configurations
        let proxies = chain.resolveProxies(from: configurations)
        let isValid = proxies.count == chain.proxyIds.count && proxies.count >= 2

        return UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
            guard let self else { return nil }
            var actions: [UIAction] = []

            if isValid {
                actions.append(UIAction(title: String(localized: "Test Latency"), image: UIImage(systemName: "gauge.with.dots.needle.67percent")) { _ in
                    self.operations.latency.testChain(chain)
                })
            }

            actions.append(UIAction(title: String(localized: "Edit"), image: UIImage(systemName: "pencil")) { _ in
                self.presentEditor(for: chain)
            })

            actions.append(UIAction(title: String(localized: "Delete"), image: UIImage(systemName: "trash"), attributes: .destructive) { _ in
                self.operations.chains.delete(chain)
            })

            return UIMenu(children: actions)
        }
    }

    // MARK: - Actions

    @objc private func addTapped() {
        if container.configurationStore.configurations.count < 2 {
            let alert = UIAlertController(
                title: String(localized: "Not Enough Proxies"),
                message: String(localized: "A proxy chain needs at least 2 proxies."),
                preferredStyle: .alert
            )
            alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .cancel))
            present(alert, animated: true)
            return
        }
        presentEditor(for: nil)
    }

    @objc private func testAllTapped() {
        operations.latency.testChains(container.chainStore.chains)
    }

    private func presentEditor(for chain: ProxyChain?) {
        let editor = TVChainEditorViewController(container: container, chain: chain) { [weak self] newChain in
            if chain != nil {
                self?.operations.chains.update(newChain)
            } else {
                self?.operations.chains.add(newChain)
            }
        }
        let nav = UINavigationController(rootViewController: editor)
        nav.modalPresentationStyle = .fullScreen
        present(nav, animated: true)
    }

    private func chain(_ id: UUID) -> ProxyChain? {
        container.chainStore.chains.first { $0.id == id }
    }
}
