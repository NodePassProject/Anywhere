//
//  TVHostMappingsViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/25/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVHostMappingsViewController: TVSettingsViewController {
    static let symbol = "signpost.right.fill"

    init() {
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Host Mappings")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: Self.symbol)
    }

    override var initialFocusIndexPath: IndexPath? {
        IndexPath(row: sections[0].items.count - 1, section: 0)
    }

    override var sections: [TVSettingsSection] {
        var seen = Set<HostMapping>()
        let mappings = HostMapping.load().filter { seen.insert($0).inserted }
        let items = mappings.map { mapping in
            TVSettingsItem.value(mapping.host, id: "value:\(mapping.host)\n\(mapping.address)", value: mapping.address) {
                Self.store(mappings.filter { $0 != mapping })
            }
        }
        return [
            TVSettingsSection(items: items + [
                .page(String(localized: "Add Host Mapping"), id: "add") {
                    TVHostMappingEditorViewController { mapping in
                        guard !mappings.contains(mapping) else { return }
                        Self.store(mappings + [mapping])
                    }
                },
            ]),
        ]
    }

    private static func store(_ mappings: [HostMapping]) {
        HostMapping.store(mappings)
        DNSHosts.shared.invalidate()
        AWNotificationCenter.post(.tunnelSettings)
    }
}

final class TVHostMappingEditorViewController: TVSettingsViewController {
    private let add: (HostMapping) -> Void
    private var host = ""
    private var address = ""

    init(add: @escaping (HostMapping) -> Void) {
        self.add = add
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Add Host Mapping")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: TVHostMappingsViewController.symbol)
    }

    override var sections: [TVSettingsSection] {
        [
            TVSettingsSection(items: [
                .text(
                    String(localized: "Host"),
                    value: host,
                    input: TVSettingsTextInput(keyboardType: .URL)
                ) { [weak self] text in
                    self?.host = text.trimmingCharacters(in: .whitespacesAndNewlines)
                },
                .text(
                    String(localized: "Address"),
                    value: address,
                    input: TVSettingsTextInput(keyboardType: .numbersAndPunctuation)
                ) { [weak self] text in
                    self?.address = text.trimmingCharacters(in: .whitespacesAndNewlines)
                },
            ]),
            TVSettingsSection(items: [
                .action(String(localized: "Add")) { [weak self] in
                    self?.commit()
                },
            ]),
        ]
    }

    private func commit() {
        let mapping = HostMapping(host: host, address: address)
        guard mapping.isValid else {
            presentAlert(
                title: String(localized: "Invalid Host Mapping"),
                message: String(localized: "Enter a valid host mapping.")
            )
            return
        }
        add(mapping)
        navigationController?.popViewController(animated: true)
    }
}
