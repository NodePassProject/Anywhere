//
//  TVCardCell.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

class TVCardCell: UICollectionViewCell {
    enum Metrics {
        static let cornerRadius: CGFloat = 32
        static let padding: CGFloat = 28
        static let focusedScale: CGFloat = 1.06
    }

    private let backgroundCard = UIView()

    var primaryTextColor: UIColor {
        isFocused ? .black : .label
    }

    var secondaryTextColor: UIColor {
        isFocused ? UIColor.black.withAlphaComponent(0.5) : UIColor.label.withAlphaComponent(0.5)
    }

    override init(frame: CGRect) {
        super.init(frame: frame)

        backgroundCard.translatesAutoresizingMaskIntoConstraints = false
        backgroundCard.layer.cornerRadius = Metrics.cornerRadius
        backgroundCard.layer.cornerCurve = .continuous
        contentView.addSubview(backgroundCard)

        layer.shadowColor = UIColor.black.cgColor
        layer.shadowOffset = CGSize(width: 0, height: 20)
        layer.shadowRadius = 15
        layer.shadowOpacity = 0

        NSLayoutConstraint.activate([
            backgroundCard.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
            backgroundCard.trailingAnchor.constraint(equalTo: contentView.trailingAnchor),
            backgroundCard.topAnchor.constraint(equalTo: contentView.topAnchor),
            backgroundCard.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
        ])

        updateFocusAppearance()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func updateFocusAppearance() {
        backgroundCard.backgroundColor = UIColor.white.withAlphaComponent(isFocused ? 0.9 : 0.1)
        transform = isFocused ? CGAffineTransform(scaleX: Metrics.focusedScale, y: Metrics.focusedScale) : .identity
        layer.shadowOpacity = isFocused ? 0.3 : 0
    }

    override func didUpdateFocus(in context: UIFocusUpdateContext, with coordinator: UIFocusAnimationCoordinator) {
        super.didUpdateFocus(in: context, with: coordinator)
        coordinator.addCoordinatedAnimations {
            self.updateFocusAppearance()
        }
    }

    override func prepareForReuse() {
        super.prepareForReuse()
        updateFocusAppearance()
    }
}
