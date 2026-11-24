//
//  TVStatCardCell.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

final class TVStatCardCell: TVCardCell {
    static let reuseIdentifier = "TVStatCardCell"

    private let iconView = UIImageView()
    private let titleLabel = UILabel()
    private let valueLabel = UILabel()
    private let detailLabel = UILabel()

    override init(frame: CGRect) {
        super.init(frame: frame)

        iconView.contentMode = .center
        iconView.preferredSymbolConfiguration = UIImage.SymbolConfiguration(pointSize: 24, weight: .semibold)
        iconView.setContentHuggingPriority(.required, for: .horizontal)

        titleLabel.font = .systemFont(ofSize: 27, weight: .medium)

        valueLabel.font = .monospacedDigitSystemFont(ofSize: 50, weight: .semibold)
        valueLabel.adjustsFontSizeToFitWidth = true
        valueLabel.minimumScaleFactor = 0.6

        detailLabel.font = .monospacedDigitSystemFont(ofSize: 23, weight: .medium)

        let titleRow = UIStackView(arrangedSubviews: [iconView, titleLabel])
        titleRow.axis = .horizontal
        titleRow.alignment = .center
        titleRow.spacing = 12
        titleRow.translatesAutoresizingMaskIntoConstraints = false

        valueLabel.translatesAutoresizingMaskIntoConstraints = false
        detailLabel.translatesAutoresizingMaskIntoConstraints = false

        contentView.addSubview(titleRow)
        contentView.addSubview(valueLabel)
        contentView.addSubview(detailLabel)

        NSLayoutConstraint.activate([
            titleRow.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            titleRow.trailingAnchor.constraint(lessThanOrEqualTo: contentView.trailingAnchor, constant: -Metrics.padding),
            titleRow.topAnchor.constraint(equalTo: contentView.topAnchor, constant: Metrics.padding),

            valueLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            valueLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            valueLabel.topAnchor.constraint(equalTo: titleRow.bottomAnchor, constant: 16),

            detailLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            detailLabel.trailingAnchor.constraint(lessThanOrEqualTo: contentView.trailingAnchor, constant: -Metrics.padding),
            detailLabel.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -Metrics.padding),
        ])

        updateFocusAppearance()
    }

    func configure(title: String, symbol: String, value: String, detail: String?) {
        iconView.image = UIImage(systemName: symbol)
        titleLabel.text = title
        valueLabel.text = value
        detailLabel.text = detail
    }

    override func updateFocusAppearance() {
        super.updateFocusAppearance()
        iconView.tintColor = secondaryTextColor
        titleLabel.textColor = secondaryTextColor
        valueLabel.textColor = primaryTextColor
        detailLabel.textColor = secondaryTextColor
    }
}
