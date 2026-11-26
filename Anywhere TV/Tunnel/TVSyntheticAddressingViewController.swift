//
//  TVSyntheticAddressingViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/25/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVSyntheticAddressingViewController: TVSettingsViewController {
    init() {
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Synthetic Addressing")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "envelope.front")
    }

    override var initialFocusIndexPath: IndexPath? {
        IndexPath(row: sections[0].items.count - 1, section: 0)
    }

    override var sections: [TVSettingsSection] {
        let suffixes = AWCore.getSyntheticAddressExcludedDomainSuffixes()
        return [
            .list(
                String(localized: "Excluded Domain Suffixes"),
                values: suffixes,
                addTitle: String(localized: "Add Domain Suffix"),
                input: TVSettingsTextInput(placeholder: String(localized: "Domain Suffix"), keyboardType: .URL),
                add: { [weak self] text in
                    let suffix = text.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !suffix.isEmpty else { return }
                    guard DNSName.normalizedDomainSuffix(suffix) != nil else {
                        self?.presentAlert(
                            title: String(localized: "Invalid Domain Suffix"),
                            message: String(localized: "Enter a valid domain suffix.")
                        )
                        return
                    }
                    guard !suffixes.contains(suffix) else { return }
                    AWCore.setSyntheticAddressExcludedDomainSuffixes(suffixes + [suffix])
                    AWNotificationCenter.post(.tunnelSettings)
                },
                remove: { suffix in
                    AWCore.setSyntheticAddressExcludedDomainSuffixes(suffixes.filter { $0 != suffix })
                    AWNotificationCenter.post(.tunnelSettings)
                }
            ),
        ]
    }
}
