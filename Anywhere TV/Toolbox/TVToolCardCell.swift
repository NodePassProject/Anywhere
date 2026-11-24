//
//  TVToolCardCell.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

final class TVToolCardCell: TVCardCell {
    static let reuseIdentifier = "TVToolCardCell"

    private enum Layout {
        static let iconPointSize: CGFloat = 46
        static let iconHeight: CGFloat = 64
        static let statusDotSize: CGFloat = 10
    }

    private let iconView = UIImageView()
    private let nameLabel = UILabel()
    private let summaryLabel = UILabel()
    private let statusDot = UIView()
    private let statusLabel = UILabel()
    private let statusRow = UIStackView()

    override init(frame: CGRect) {
        super.init(frame: frame)

        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.contentMode = .left
        iconView.preferredSymbolConfiguration = UIImage.SymbolConfiguration(pointSize: Layout.iconPointSize, weight: .medium)

        nameLabel.font = .systemFont(ofSize: 34, weight: .semibold)

        summaryLabel.font = .systemFont(ofSize: 25, weight: .regular)
        summaryLabel.numberOfLines = 2

        statusDot.translatesAutoresizingMaskIntoConstraints = false
        statusDot.layer.cornerRadius = Layout.statusDotSize / 2

        statusLabel.font = .systemFont(ofSize: 23, weight: .medium)

        statusRow.axis = .horizontal
        statusRow.alignment = .center
        statusRow.spacing = 10
        statusRow.addArrangedSubview(statusDot)
        statusRow.addArrangedSubview(statusLabel)

        let textStack = UIStackView(arrangedSubviews: [nameLabel, summaryLabel])
        textStack.axis = .vertical
        textStack.alignment = .leading
        textStack.spacing = 6
        textStack.translatesAutoresizingMaskIntoConstraints = false

        statusRow.translatesAutoresizingMaskIntoConstraints = false

        contentView.addSubview(iconView)
        contentView.addSubview(textStack)
        contentView.addSubview(statusRow)

        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            iconView.trailingAnchor.constraint(lessThanOrEqualTo: contentView.trailingAnchor, constant: -Metrics.padding),
            iconView.topAnchor.constraint(equalTo: contentView.topAnchor, constant: Metrics.padding),
            iconView.heightAnchor.constraint(equalToConstant: Layout.iconHeight),

            textStack.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            textStack.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -Metrics.padding),
            textStack.topAnchor.constraint(equalTo: iconView.bottomAnchor, constant: 20),

            statusDot.widthAnchor.constraint(equalToConstant: Layout.statusDotSize),
            statusDot.heightAnchor.constraint(equalToConstant: Layout.statusDotSize),

            statusRow.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: Metrics.padding),
            statusRow.trailingAnchor.constraint(lessThanOrEqualTo: contentView.trailingAnchor, constant: -Metrics.padding),
            statusRow.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -Metrics.padding),
        ])

        updateFocusAppearance()
    }

    func configure(with tool: TVTool, status: TVToolStatus?) {
        iconView.image = UIImage(systemName: tool.symbol)
        nameLabel.text = tool.name
        summaryLabel.text = tool.summary
        statusRow.isHidden = status == nil
        statusDot.backgroundColor = status?.color
        statusLabel.text = status?.text
    }

    override func updateFocusAppearance() {
        super.updateFocusAppearance()
        iconView.tintColor = primaryTextColor
        nameLabel.textColor = primaryTextColor
        summaryLabel.textColor = secondaryTextColor
        statusLabel.textColor = secondaryTextColor
    }
}
