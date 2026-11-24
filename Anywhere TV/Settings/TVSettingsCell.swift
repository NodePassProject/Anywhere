//
//  TVSettingsCell.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

final class TVSettingsCell: UITableViewCell {
    static let reuseIdentifier = "TVSettingsCell"

    private let activityIndicator = UIActivityIndicatorView(style: .medium)

    override init(style: UITableViewCell.CellStyle, reuseIdentifier: String?) {
        super.init(style: .value1, reuseIdentifier: reuseIdentifier)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func configure(with item: TVSettingsItem) {
        textLabel?.text = item.title
        detailTextLabel?.text = item.valueText
        contentView.alpha = item.isEnabled ? 1 : 0.4

        switch item.accessory {
        case .none:
            accessoryView = nil
            accessoryType = .none
        case .disclosure:
            accessoryView = nil
            accessoryType = .disclosureIndicator
        case .checkmark:
            accessoryView = nil
            accessoryType = .checkmark
        case .activity:
            accessoryType = .none
            accessoryView = activityIndicator
            activityIndicator.startAnimating()
        }
        updateActivityIndicatorColor()
    }

    override func didUpdateFocus(in context: UIFocusUpdateContext, with coordinator: UIFocusAnimationCoordinator) {
        super.didUpdateFocus(in: context, with: coordinator)
        coordinator.addCoordinatedAnimations {
            self.updateActivityIndicatorColor()
        }
    }

    private func updateActivityIndicatorColor() {
        activityIndicator.color = isFocused ? UIColor.black.withAlphaComponent(0.4) : UIColor.label.withAlphaComponent(0.3)
    }
}
