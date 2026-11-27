//
//  TVProxyCell.swift
//  Anywhere
//
//  Created by NodePassProject on 3/29/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVProxyCell: TVCardCell {
    static let reuseIdentifier = "TVProxyCell"

    private enum Layout {
        static let verticalPadding: CGFloat = 24
        static let tagsHeight: CGFloat = 32
        static let latencySpacing: CGFloat = 12
    }

    private let nameLabel = UILabel()
    private let checkmarkView = UIImageView()
    private let tagsView = TVProxyTagsView()
    private let latencyView = TVLatencyView()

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

        tagsView.translatesAutoresizingMaskIntoConstraints = false

        latencyView.translatesAutoresizingMaskIntoConstraints = false

        contentView.addSubview(nameRow)
        contentView.addSubview(tagsView)
        contentView.addSubview(latencyView)

        NSLayoutConstraint.activate([
            nameRow.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            nameRow.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            nameRow.topAnchor.constraint(equalTo: contentView.topAnchor, constant: Layout.verticalPadding),

            tagsView.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            tagsView.trailingAnchor.constraint(equalTo: latencyView.leadingAnchor, constant: -Layout.latencySpacing),
            tagsView.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -Layout.verticalPadding),
            tagsView.heightAnchor.constraint(equalToConstant: Layout.tagsHeight),

            latencyView.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            latencyView.centerYAnchor.constraint(equalTo: tagsView.centerYAnchor),
        ])

        updateFocusAppearance()
    }

    // MARK: - Configuration

    func configure(_ item: ProxyListItem) {
        nameLabel.text = item.name
        checkmarkView.isHidden = !item.isSelected
        tagsView.tags = item.tags(morphLabel: String(localized: "Morph"))
        latencyView.latency = item.latency
    }

    override func updateFocusAppearance() {
        super.updateFocusAppearance()
        overrideUserInterfaceStyle = isFocused ? .light : .unspecified
        nameLabel.textColor = primaryTextColor
        tagsView.tagColor = primaryTextColor
        latencyView.secondaryColor = secondaryTextColor
    }

    override func prepareForReuse() {
        super.prepareForReuse()
        configurationUpdateHandler = nil
        latencyView.latency = nil
    }
}

final class TVProxyTagsView: UIView {
    private enum Layout {
        static let spacing: CGFloat = 8
        static let horizontalPadding: CGFloat = 12
        static let cornerRadius: CGFloat = 8
    }

    private var chips: [(container: UIView, label: UILabel)] = []

    var tags: [String] = [] {
        didSet {
            guard tags != oldValue else { return }
            reloadChips()
        }
    }

    var tagColor: UIColor = .label {
        didSet { applyColors() }
    }

    private func reloadChips() {
        while chips.count < tags.count {
            let label = UILabel()
            label.font = .systemFont(ofSize: 20, weight: .medium)
            label.textAlignment = .center
            let container = UIView()
            container.layer.cornerRadius = Layout.cornerRadius
            container.layer.cornerCurve = .continuous
            container.addSubview(label)
            addSubview(container)
            chips.append((container, label))
        }
        for (index, chip) in chips.enumerated() {
            chip.label.text = index < tags.count ? tags[index] : nil
        }
        applyColors()
        setNeedsLayout()
    }

    private func applyColors() {
        for chip in chips {
            chip.label.textColor = tagColor.withAlphaComponent(0.6)
            chip.container.backgroundColor = tagColor.withAlphaComponent(0.1)
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let isRightToLeft = effectiveUserInterfaceLayoutDirection == .rightToLeft
        var offset: CGFloat = 0
        var isOverflowing = false
        for (index, chip) in chips.enumerated() {
            guard index < tags.count, !isOverflowing else {
                chip.container.isHidden = true
                continue
            }
            let width = ceil(chip.label.intrinsicContentSize.width) + Layout.horizontalPadding * 2
            if offset + width > bounds.width {
                isOverflowing = true
                chip.container.isHidden = true
                continue
            }
            chip.container.isHidden = false
            chip.container.frame = CGRect(
                x: isRightToLeft ? bounds.width - offset - width : offset,
                y: 0,
                width: width,
                height: bounds.height
            )
            chip.label.frame = chip.container.bounds
            offset += width + Layout.spacing
        }
    }
}
