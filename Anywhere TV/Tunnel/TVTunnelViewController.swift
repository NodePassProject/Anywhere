//
//  TVTunnelViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 8/27/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVTunnelViewController: TVSettingsViewController {
    private let container: AppContainer
    private lazy var operations = Operations(container: container)

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Tunnel")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "hammer.fill")
    }

    override var sections: [TVSettingsSection] {
        [
            TVSettingsSection(items: [
                .toggle(
                    String(localized: "Always On"),
                    symbol: "poweron",
                    isOn: AWCore.getAlwaysOnEnabled(),
                    isEnabled: !container.tunnel.pendingReconnect
                ) { [weak self] newValue in
                    AWCore.setAlwaysOnEnabled(newValue)
                    self?.operations.tunnel.reconnect()
                },
                .page(String(localized: "Tunnel Scope"), symbol: "scope") {
                    TVTunnelScopeViewController()
                },
            ]),
            TVSettingsSection(items: [
                .page(String(localized: "Synthetic Addressing"), symbol: "envelope.front") {
                    TVSyntheticAddressingViewController()
                },
                .page(String(localized: "DNS"), symbol: "rectangle.and.text.magnifyingglass") {
                    TVDNSViewController()
                },
            ]),
            TVSettingsSection(items: [
                .choice(
                    String(localized: "Mode"),
                    symbol: "gearshape.2.fill",
                    summary: AWCore.getProxyMode().summary,
                    options: ProxyMode.allCases.map { (value: $0, title: $0.title, summary: $0.summary) },
                    selection: AWCore.getProxyMode()
                ) { mode in
                    AWCore.setProxyMode(mode)
                    AWNotificationCenter.post(.tunnelSettings)
                },
            ]),
        ]
    }
}
