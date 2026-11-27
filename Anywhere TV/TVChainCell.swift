//
//  TVChainCell.swift
//  Anywhere
//
//  Created by NodePassProject on 3/29/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVChainCell: TVCardCell {
    static let reuseIdentifier = "TVChainCell"

    private enum Layout {
        static let verticalPadding: CGFloat = 24
        static let routeSpacing: CGFloat = 8
        static let latencySpacing: CGFloat = 12
    }

    private let nameLabel = UILabel()
    private let checkmarkView = UIImageView()
    private let routeLabel = UILabel()
    private let infoLabel = UILabel()
    private let latencyView = TVLatencyView()

    private var proxyNames: [String] = []
    private var isValid = true

    override init(frame: CGRect) {
        super.init(frame: frame)

        nameLabel.font = .systemFont(ofSize: 32, weight: .medium)
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentHuggingPriority(.defaultLow, for: .horizontal)
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        checkmarkView.image = UIImage(
            systemName: "checkmark.circle.fill",
            withConfiguration: UIImage.SymbolConfiguration(pointSize: 28, weight: .semibold)
        )
        checkmarkView.tintColor = .systemBlue
        checkmarkView.setContentHuggingPriority(.required, for: .horizontal)
        checkmarkView.setContentCompressionResistancePriority(.required, for: .horizontal)

        let nameRow = UIStackView(arrangedSubviews: [nameLabel, checkmarkView])
        nameRow.axis = .horizontal
        nameRow.alignment = .center
        nameRow.spacing = 12
        nameRow.translatesAutoresizingMaskIntoConstraints = false

        routeLabel.font = .systemFont(ofSize: 22, weight: .regular)
        routeLabel.lineBreakMode = .byTruncatingMiddle
        routeLabel.translatesAutoresizingMaskIntoConstraints = false

        infoLabel.font = .systemFont(ofSize: 20, weight: .regular)
        infoLabel.lineBreakMode = .byTruncatingTail
        infoLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        infoLabel.translatesAutoresizingMaskIntoConstraints = false

        latencyView.translatesAutoresizingMaskIntoConstraints = false

        contentView.addSubview(nameRow)
        contentView.addSubview(routeLabel)
        contentView.addSubview(infoLabel)
        contentView.addSubview(latencyView)

        NSLayoutConstraint.activate([
            nameRow.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            nameRow.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            nameRow.topAnchor.constraint(equalTo: contentView.topAnchor, constant: Layout.verticalPadding),

            routeLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            routeLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            routeLabel.topAnchor.constraint(equalTo: nameRow.bottomAnchor, constant: Layout.routeSpacing),

            infoLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            infoLabel.trailingAnchor.constraint(lessThanOrEqualTo: latencyView.leadingAnchor, constant: -Layout.latencySpacing),
            infoLabel.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -Layout.verticalPadding),

            latencyView.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            latencyView.centerYAnchor.constraint(equalTo: infoLabel.centerYAnchor),
        ])

        updateFocusAppearance()
    }

    // MARK: - Configuration

    func configure(_ item: ChainListItem) {
        nameLabel.text = item.name
        checkmarkView.isHidden = !item.isSelected
        proxyNames = item.proxyNames
        isValid = item.isValid
        infoLabel.text = item.isValid ? item.infoText : nil
        latencyView.latency = item.isValid ? item.latency : nil
        contentView.alpha = item.isValid ? 1 : 0.6
        updateRoute()
    }

    private func updateRoute() {
        guard isValid else {
            routeLabel.attributedText = nil
            routeLabel.text = String(localized: "Invalid chain — some proxies are missing")
            routeLabel.textColor = .systemRed
            return
        }
        let route = NSMutableAttributedString()
        for (index, name) in proxyNames.enumerated() {
            if index > 0 {
                route.append(NSAttributedString(string: "  →  ", attributes: [.foregroundColor: tertiaryTextColor]))
            }
            route.append(NSAttributedString(string: name, attributes: [.foregroundColor: secondaryTextColor]))
        }
        routeLabel.attributedText = route
    }

    private var tertiaryTextColor: UIColor {
        primaryTextColor.withAlphaComponent(0.3)
    }

    override func updateFocusAppearance() {
        super.updateFocusAppearance()
        overrideUserInterfaceStyle = isFocused ? .light : .unspecified
        nameLabel.textColor = primaryTextColor
        infoLabel.textColor = tertiaryTextColor
        latencyView.secondaryColor = secondaryTextColor
        updateRoute()
    }

    override func prepareForReuse() {
        super.prepareForReuse()
        configurationUpdateHandler = nil
        latencyView.latency = nil
        contentView.alpha = 1
    }
}
