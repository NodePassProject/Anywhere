//
//  TVCardGridViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit

class TVCardGridViewController: UIViewController, UICollectionViewDelegate {
    private enum Metrics {
        static let spacing: CGFloat = 32
        static let horizontalInset: CGFloat = 80
        static let headerHeight: CGFloat = 92
        static let sectionTop: CGFloat = 12
        static let sectionBottom: CGFloat = 28
        static let topInset: CGFloat = 20
        static let topFade: CGFloat = 36
    }

    var columns: Int { 3 }

    var cardHeight: CGFloat { 132 }

    var initialFocusIndexPath: IndexPath? { nil }

    var emptyMessage: String? {
        didSet { updateEmptyMessage() }
    }

    private(set) lazy var collectionView = UICollectionView(frame: .zero, collectionViewLayout: makeLayout())
    private let fadeMask = CAGradientLayer()
    private var needsInitialFocus = true
    private var preferredIndexPath: IndexPath?
    private weak var focusTarget: UICollectionViewCell?

    func hasHeader(inSection section: Int) -> Bool {
        false
    }

    func loadContentIfNeeded() {}

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()

        fadeMask.colors = [UIColor.clear, UIColor.clear, UIColor.black, UIColor.black].map(\.cgColor)
        view.layer.mask = fadeMask

        collectionView.translatesAutoresizingMaskIntoConstraints = false
        collectionView.backgroundColor = .clear
        collectionView.delegate = self
        collectionView.remembersLastFocusedIndexPath = true
        collectionView.contentInset.top = Metrics.topInset
        view.addSubview(collectionView)

        NSLayoutConstraint.activate([
            collectionView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            collectionView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            collectionView.topAnchor.constraint(equalTo: view.topAnchor),
            collectionView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
    }

    override func viewIsAppearing(_ animated: Bool) {
        super.viewIsAppearing(animated)
        guard needsInitialFocus else { return }
        loadContentIfNeeded()
        view.layoutIfNeeded()
        guard let indexPath = initialFocusIndexPath else { return }
        collectionView.scrollToItem(at: indexPath, at: .centeredVertically, animated: false)
        collectionView.layoutIfNeeded()
        preferredIndexPath = indexPath
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        updateFadeMask()
    }

    // MARK: - Layout

    private func makeLayout() -> UICollectionViewLayout {
        UICollectionViewCompositionalLayout { [weak self] sectionIndex, environment in
            let columns = CGFloat(self?.columns ?? 1)
            let available = environment.container.contentSize.width
                - Metrics.horizontalInset * 2
                - Metrics.spacing * (columns - 1)
            let item = NSCollectionLayoutItem(layoutSize: NSCollectionLayoutSize(
                widthDimension: .absolute(floor(available / columns)),
                heightDimension: .fractionalHeight(1)
            ))
            let group = NSCollectionLayoutGroup.horizontal(
                layoutSize: NSCollectionLayoutSize(
                    widthDimension: .fractionalWidth(1),
                    heightDimension: .absolute(self?.cardHeight ?? 0)
                ),
                subitems: [item]
            )
            group.interItemSpacing = .fixed(Metrics.spacing)

            let section = NSCollectionLayoutSection(group: group)
            section.interGroupSpacing = Metrics.spacing
            section.contentInsetsReference = .none
            section.contentInsets = NSDirectionalEdgeInsets(
                top: Metrics.sectionTop,
                leading: Metrics.horizontalInset,
                bottom: Metrics.sectionBottom,
                trailing: Metrics.horizontalInset
            )
            if self?.hasHeader(inSection: sectionIndex) == true {
                section.boundarySupplementaryItems = [
                    NSCollectionLayoutBoundarySupplementaryItem(
                        layoutSize: NSCollectionLayoutSize(
                            widthDimension: .fractionalWidth(1),
                            heightDimension: .absolute(Metrics.headerHeight)
                        ),
                        elementKind: UICollectionView.elementKindSectionHeader,
                        alignment: .top
                    )
                ]
            }
            return section
        }
    }

    private func updateFadeMask() {
        let height = view.bounds.height
        guard height > 0 else { return }
        let end = view.safeAreaInsets.top + Metrics.topInset
        let start = max(0, end - Metrics.topFade)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        fadeMask.frame = view.bounds
        fadeMask.locations = [0, start / height, end / height, 1].map { NSNumber(value: Double($0)) }
        CATransaction.commit()
    }

    // MARK: - Empty State

    private func updateEmptyMessage() {
        guard let emptyMessage else {
            collectionView.backgroundView = nil
            return
        }
        let label = collectionView.backgroundView as? UILabel ?? UILabel()
        label.text = emptyMessage
        label.textColor = .secondaryLabel
        label.font = .systemFont(ofSize: 32, weight: .medium)
        label.textAlignment = .center
        collectionView.backgroundView = label
    }

    // MARK: - Focus

    override var preferredFocusEnvironments: [UIFocusEnvironment] {
        if let focusTarget {
            return [focusTarget]
        }
        return [collectionView] + super.preferredFocusEnvironments
    }

    func indexPathForPreferredFocusedView(in collectionView: UICollectionView) -> IndexPath? {
        preferredIndexPath
    }

    func collectionView(_ collectionView: UICollectionView, didUpdateFocusIn context: UICollectionViewFocusUpdateContext, with coordinator: UIFocusAnimationCoordinator) {
        guard context.nextFocusedIndexPath != nil else { return }
        needsInitialFocus = false
        preferredIndexPath = nil
    }

    @discardableResult
    func focusItem(at indexPath: IndexPath) -> Bool {
        guard let navigationController, presentedViewController == nil else { return false }
        let contentOffset = collectionView.contentOffset
        collectionView.scrollToItem(at: indexPath, at: .centeredVertically, animated: false)
        collectionView.layoutIfNeeded()
        if let cell = collectionView.cellForItem(at: indexPath) {
            focusTarget = cell
            navigationController.setNeedsFocusUpdate()
            navigationController.updateFocusIfNeeded()
            focusTarget = nil
            if cell.isFocused { return true }
        }
        collectionView.contentOffset = contentOffset
        return false
    }
}
