//
//  TVTunnelScopeViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/25/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVTunnelScopeViewController: TVSettingsViewController {
    init() {
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Tunnel Scope")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "scope")
    }

    override var initialFocusIndexPath: IndexPath? {
        IndexPath(row: sections[0].items.count - 1, section: 0)
    }

    override var sections: [TVSettingsSection] {
        [
            routeSection(
                String(localized: "Included Routes"),
                routes: AWCore.getTunnelIncludedRoutes(),
                set: AWCore.setTunnelIncludedRoutes
            ),
            routeSection(
                String(localized: "Excluded Routes"),
                routes: AWCore.getTunnelExcludedRoutes(),
                set: AWCore.setTunnelExcludedRoutes
            ),
        ]
    }

    // MARK: - Routes

    private func routeSection(
        _ title: String,
        routes: [String],
        set: @escaping ([String]) -> Void
    ) -> TVSettingsSection {
        .list(
            title,
            values: routes,
            addTitle: String(localized: "Add Route"),
            input: TVSettingsTextInput(placeholder: String(localized: "Route"), keyboardType: .numbersAndPunctuation),
            add: { [weak self] text in
                let route = text.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !route.isEmpty else { return }
                guard IPRoute(route) != nil else {
                    self?.presentAlert(
                        title: String(localized: "Invalid Route"),
                        message: String(localized: "Enter a valid route.")
                    )
                    return
                }
                guard !routes.contains(route) else { return }
                set(routes + [route])
                AWNotificationCenter.post(.tunnelSettings)
            },
            remove: { route in
                set(routes.filter { $0 != route })
                AWNotificationCenter.post(.tunnelSettings)
            }
        )
    }
}
