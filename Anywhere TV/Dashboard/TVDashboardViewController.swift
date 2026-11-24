//
//  TVDashboardViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit
import NetworkExtension
import AnywhereCore
import AnywhereData

private nonisolated enum TVStat: Hashable, CaseIterable {
    case upload
    case download
    case tcp
    case udp
    case memory

    var title: String {
        switch self {
        case .upload: String(localized: "Upload")
        case .download: String(localized: "Download")
        case .tcp: String(localized: "TCP")
        case .udp: String(localized: "UDP")
        case .memory: String(localized: "Memory")
        }
    }

    var symbol: String {
        switch self {
        case .upload: "arrow.up"
        case .download: "arrow.down"
        case .tcp: "arrow.left.arrow.right"
        case .udp: "arrow.left.and.right"
        case .memory: "memorychip"
        }
    }
}

class TVDashboardViewController: UIViewController {
    private enum Metrics {
        static let columns = 4
        static let spacing: CGFloat = 40
        static let horizontalInset: CGFloat = 80
        static let cardHeight: CGFloat = 230
        static let topInset: CGFloat = 120
        static let disconnectedSpacing: CGFloat = 40
    }

    private let container: AppContainer
    private let showLaunchpad: () -> Void
    private lazy var collectionView = UICollectionView(frame: .zero, collectionViewLayout: makeLayout())
    private let disconnectedLabel = UILabel()
    private let launchpadButton = UIButton(type: .system)
    private let disconnectedStack = UIStackView()
    private var dataSource: UICollectionViewDiffableDataSource<Int, TVStat>?
    private var lastRenderedConnectedState: Bool?

    private var stats: ConnectionStats { container.stats }
    private var isConnected: Bool { container.tunnel.rawStatus == .connected }

    init(container: AppContainer, showLaunchpad: @escaping () -> Void) {
        self.container = container
        self.showLaunchpad = showLaunchpad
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
        collectionView.remembersLastFocusedIndexPath = true
        collectionView.contentInset.top = Metrics.topInset
        collectionView.register(TVStatCardCell.self, forCellWithReuseIdentifier: TVStatCardCell.reuseIdentifier)
        view.addSubview(collectionView)

        disconnectedLabel.text = String(localized: "Not Connected")
        disconnectedLabel.font = .systemFont(ofSize: 44, weight: .medium)
        disconnectedLabel.textColor = .secondaryLabel

        launchpadButton.setTitle(String(localized: "Go to Launchpad"), for: .normal)
        launchpadButton.addTarget(self, action: #selector(launchpadButtonTapped), for: .primaryActionTriggered)

        disconnectedStack.axis = .vertical
        disconnectedStack.alignment = .center
        disconnectedStack.spacing = Metrics.disconnectedSpacing
        disconnectedStack.translatesAutoresizingMaskIntoConstraints = false
        disconnectedStack.addArrangedSubview(disconnectedLabel)
        disconnectedStack.addArrangedSubview(launchpadButton)
        view.addSubview(disconnectedStack)

        NSLayoutConstraint.activate([
            collectionView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            collectionView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            collectionView.topAnchor.constraint(equalTo: view.topAnchor),
            collectionView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            disconnectedStack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            disconnectedStack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])

        let dataSource = UICollectionViewDiffableDataSource<Int, TVStat>(collectionView: collectionView) { [weak self] collectionView, indexPath, stat in
            let cell = collectionView.dequeueReusableCell(withReuseIdentifier: TVStatCardCell.reuseIdentifier, for: indexPath)
            if let self {
                (cell as? TVStatCardCell)?.configure(
                    title: stat.title,
                    symbol: stat.symbol,
                    value: value(for: stat),
                    detail: detail(for: stat)
                )
            }
            return cell
        }
        self.dataSource = dataSource

        var snapshot = NSDiffableDataSourceSnapshot<Int, TVStat>()
        snapshot.appendSections([0])
        snapshot.appendItems(TVStat.allCases, toSection: 0)
        dataSource.apply(snapshot, animatingDifferences: false)
    }

    override func updateProperties() {
        super.updateProperties()
        let connected = isConnected
        collectionView.isHidden = !connected
        disconnectedStack.isHidden = connected
        if connected != lastRenderedConnectedState {
            lastRenderedConnectedState = connected
            setNeedsFocusUpdate()
        }

        guard connected, let dataSource else { return }
        var snapshot = dataSource.snapshot()
        snapshot.reconfigureItems(snapshot.itemIdentifiers)
        dataSource.apply(snapshot, animatingDifferences: false)
    }

    // MARK: - Focus

    override var preferredFocusEnvironments: [UIFocusEnvironment] {
        isConnected ? [collectionView] : [launchpadButton]
    }

    // MARK: - Actions

    @objc private func launchpadButtonTapped() {
        showLaunchpad()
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

    // MARK: - Values

    private func value(for stat: TVStat) -> String {
        switch stat {
        case .upload: Formatting.formatBytes(stats.bytesOut)
        case .download: Formatting.formatBytes(stats.bytesIn)
        case .tcp: String(stats.tcpConnectionCount)
        case .udp: String(stats.udpConnectionCount)
        case .memory: Formatting.formatBytes(Int64(stats.memoryBytes))
        }
    }

    private func detail(for stat: TVStat) -> String? {
        switch stat {
        case .upload: Formatting.formatBytesPerSecond(stats.uploadBytesPerSecond)
        case .download: Formatting.formatBytesPerSecond(stats.downloadBytesPerSecond)
        case .tcp, .udp, .memory: nil
        }
    }
}
