//
//  TVToolboxViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVToolboxViewController: UIViewController, UICollectionViewDelegate {
    private enum Metrics {
        static let columns = 4
        static let spacing: CGFloat = 40
        static let horizontalInset: CGFloat = 80
        static let cardHeight: CGFloat = 300
        static let topInset: CGFloat = 120
    }

    private let container: AppContainer
    private lazy var collectionView = UICollectionView(frame: .zero, collectionViewLayout: makeLayout())
    private var dataSource: UICollectionViewDiffableDataSource<Int, TVTool>?

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()

        collectionView.translatesAutoresizingMaskIntoConstraints = false
        collectionView.backgroundColor = .clear
        collectionView.delegate = self
        collectionView.remembersLastFocusedIndexPath = true
        collectionView.contentInset.top = Metrics.topInset
        collectionView.register(TVToolCardCell.self, forCellWithReuseIdentifier: TVToolCardCell.reuseIdentifier)
        view.addSubview(collectionView)

        NSLayoutConstraint.activate([
            collectionView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            collectionView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            collectionView.topAnchor.constraint(equalTo: view.topAnchor),
            collectionView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])

        let dataSource = UICollectionViewDiffableDataSource<Int, TVTool>(collectionView: collectionView) { [weak self] collectionView, indexPath, tool in
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: TVToolCardCell.reuseIdentifier, for: indexPath)
            (cell as? TVToolCardCell)?.configure(with: tool, status: self?.status(for: tool))
            return cell
        }
        self.dataSource = dataSource

        var snapshot = NSDiffableDataSourceSnapshot<Int, TVTool>()
        snapshot.appendSections([0])
        snapshot.appendItems(TVTool.allCases, toSection: 0)
        dataSource.apply(snapshot, animatingDifferences: false)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        setNeedsUpdateProperties()
    }

    override func updateProperties() {
        super.updateProperties()
        guard let dataSource else { return }
        var snapshot = dataSource.snapshot()
        snapshot.reconfigureItems(snapshot.itemIdentifiers)
        dataSource.apply(snapshot, animatingDifferences: false)
    }

    // MARK: - Layout

    private func makeLayout() -> UICollectionViewLayout {
        UICollectionViewCompositionalLayout { _, environment in
            let available = environment.container.contentSize.width
                - Metrics.horizontalInset * 2
                - Metrics.spacing * CGFloat(Metrics.columns - 1)
            let item = NSCollectionLayoutItem(layoutSize: NSCollectionLayoutSize(
                widthDimension: .absolute(floor(available / CGFloat(Metrics.columns))),
                heightDimension: .fractionalHeight(1)
            ))
            let group = NSCollectionLayoutGroup.horizontal(
                layoutSize: NSCollectionLayoutSize(
                    widthDimension: .fractionalWidth(1),
                    heightDimension: .absolute(Metrics.cardHeight)
                ),
                subitems: [item]
            )
            group.interItemSpacing = .fixed(Metrics.spacing)

            let section = NSCollectionLayoutSection(group: group)
            section.interGroupSpacing = Metrics.spacing
            section.contentInsetsReference = .none
            section.contentInsets = NSDirectionalEdgeInsets(
                top: 0,
                leading: Metrics.horizontalInset,
                bottom: Metrics.spacing,
                trailing: Metrics.horizontalInset
            )
            return section
        }
    }

    // MARK: - Status

    private func status(for tool: TVTool) -> TVToolStatus? {
        switch tool {
        case .data:
            return AWCore.getICloudSyncEnabled()
                ? TVToolStatus(String(localized: "iCloud Sync On"), .on)
                : TVToolStatus(String(localized: "iCloud Sync Off"), .off)
        case .tunnel:
            return TVToolStatus(AWCore.getProxyMode().title, .neutral)
        case .purify, .routing:
            return nil
        case .trustedCertificates:
            if AWCore.getAllowInsecure() {
                return TVToolStatus(String(localized: "Allow Insecure On"), .warning)
            }
            let count = container.certificateStore.fingerprints.count
            return count > 0 ? TVToolStatus(String(localized: "\(count) certificate(s)"), .neutral) : nil
        }
    }

    // MARK: - Selection

    func collectionView(_ collectionView: UICollectionView, didSelectItemAt indexPath: IndexPath) {
        guard let tool = dataSource?.itemIdentifier(for: indexPath) else { return }
        let split = TVSettingsSplitViewController(rootViewController: page(for: tool))
        split.modalPresentationStyle = .fullScreen
        present(split, animated: true)
    }

    private func page(for tool: TVTool) -> TVSettingsViewController {
        switch tool {
        case .data: TVDataViewController(container: container)
        case .tunnel: TVTunnelViewController(container: container)
        case .purify: TVPurifyViewController(container: container)
        case .routing: TVRoutingViewController(container: container)
        case .trustedCertificates: TVTrustedCertificatesViewController(container: container)
        }
    }
}
