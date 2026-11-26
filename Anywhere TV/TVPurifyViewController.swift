//
//  TVPurifyViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVPurifyViewController: TVSettingsViewController {
    private static let rejectConfigurationId = "REJECT"

    private let container: AppContainer
    private lazy var operations = Operations(container: container)

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Purify")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "drop.fill")
    }

    override var sections: [TVSettingsSection] {
        let blockUDP = AWCore.getBlockUDP()
        let adBlockRuleSet = container.routingRuleSetStore.adBlockRuleSet
        let enforcedPreventDNSLeak = AWCore.getProxyMode().enforcedPreventDNSLeak
        return [
            TVSettingsSection(items: [
                .toggle(
                    String(localized: "Block UDP"),
                    isOn: blockUDP
                ) { newValue in
                    AWCore.setBlockUDP(newValue)
                    AWNotificationCenter.post(.tunnelSettings)
                },
                .choice(
                    String(localized: "Block QUIC"),
                    summary: String(localized: "QUIC connections through proxies may cause instability and increased wait time."),
                    options: QUICPolicy.allCases.map { (value: $0, title: $0.title, summary: nil) },
                    selection: AWCore.getQUICPolicy(),
                    isEnabled: !blockUDP
                ) { policy in
                    AWCore.setQUICPolicy(policy)
                    AWNotificationCenter.post(.tunnelSettings)
                },
                .toggle(
                    String(localized: "Block WebRTC"),
                    summary: String(localized: "Stop your device from being a CDN node without permission."),
                    isOn: AWCore.getBlockWebRTC(),
                    isEnabled: !blockUDP
                ) { newValue in
                    AWCore.setBlockWebRTC(newValue)
                    AWNotificationCenter.post(.tunnelSettings)
                },
            ]),
            TVSettingsSection(items: [
                .toggle(
                    String(localized: "Block Advertisements"),
                    isOn: adBlockRuleSet?.assignedConfigurationId == Self.rejectConfigurationId,
                    isEnabled: adBlockRuleSet != nil
                ) { [weak self] newValue in
                    guard let adBlockRuleSet else { return }
                    self?.operations.routingRuleSets.updateAssignment(
                        adBlockRuleSet,
                        configurationId: newValue ? Self.rejectConfigurationId : nil
                    )
                },
            ]),
            TVSettingsSection(items: [
                .toggle(
                    String(localized: "Prevent DNS Leak"),
                    summary: String(localized: "Provide extra DNS security."),
                    isOn: enforcedPreventDNSLeak ?? AWCore.getPreventDNSLeak(),
                    isEnabled: enforcedPreventDNSLeak == nil
                ) { newValue in
                    AWCore.setPreventDNSLeak(newValue)
                    AWNotificationCenter.post(.tunnelSettings)
                },
            ]),
        ]
    }
}
