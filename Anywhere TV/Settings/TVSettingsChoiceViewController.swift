//
//  TVSettingsChoiceViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

final class TVSettingsChoiceViewController: TVSettingsViewController {
    private let options: [TVSettingsOption]
    private let image: UIImage?
    private var selectedIndex: Int?

    init(title: String, options: [TVSettingsOption], previewImage: UIImage?) {
        self.options = options
        self.image = previewImage
        self.selectedIndex = options.firstIndex { $0.isSelected }
        super.init(nibName: nil, bundle: nil)
        self.title = title
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? { image }

    override var initialFocusIndexPath: IndexPath? {
        selectedIndex.map { IndexPath(row: $0, section: 0) }
    }

    override var sections: [TVSettingsSection] {
        let items = options.enumerated().map { index, option in
            TVSettingsItem.check(option.title, id: String(index), summary: option.summary, isSelected: index == selectedIndex) { [weak self] in
                self?.selectedIndex = index
                option.select()
                self?.navigationController?.popViewController(animated: true)
            }
        }
        return [TVSettingsSection(items: items)]
    }
}
