//
//  TVDNSViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/25/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVDNSViewController: TVSettingsViewController {
    private struct Resolver {
        let title: String
        let mode: () -> DNSMode
        let setMode: (DNSMode) -> Void
        let udpServer: () -> String
        let setUDPServer: (String) -> Void
        let dohURL: () -> String
        let setDoHURL: (String) -> Void
    }

    private let resolvers = [
        Resolver(
            title: String(localized: "Subscriptions"),
            mode: AWCore.getSubscriptionDNSMode,
            setMode: AWCore.setSubscriptionDNSMode,
            udpServer: AWCore.getSubscriptionDNSUDPServer,
            setUDPServer: AWCore.setSubscriptionDNSUDPServer,
            dohURL: AWCore.getSubscriptionDNSDoHURL,
            setDoHURL: AWCore.setSubscriptionDNSDoHURL
        ),
        Resolver(
            title: String(localized: "Proxies"),
            mode: AWCore.getProxyDNSMode,
            setMode: AWCore.setProxyDNSMode,
            udpServer: AWCore.getProxyDNSUDPServer,
            setUDPServer: AWCore.setProxyDNSUDPServer,
            dohURL: AWCore.getProxyDNSDoHURL,
            setDoHURL: AWCore.setProxyDNSDoHURL
        ),
        Resolver(
            title: String(localized: "ECH"),
            mode: AWCore.getECHDNSMode,
            setMode: AWCore.setECHDNSMode,
            udpServer: AWCore.getECHDNSUDPServer,
            setUDPServer: AWCore.setECHDNSUDPServer,
            dohURL: AWCore.getECHDNSDoHURL,
            setDoHURL: AWCore.setECHDNSDoHURL
        ),
        Resolver(
            title: String(localized: "Local Requests"),
            mode: AWCore.getLocalRequestDNSMode,
            setMode: AWCore.setLocalRequestDNSMode,
            udpServer: AWCore.getLocalRequestDNSUDPServer,
            setUDPServer: AWCore.setLocalRequestDNSUDPServer,
            dohURL: AWCore.getLocalRequestDNSDoHURL,
            setDoHURL: AWCore.setLocalRequestDNSDoHURL
        ),
    ]

    init() {
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "DNS")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "rectangle.and.text.magnifyingglass")
    }

    override var sections: [TVSettingsSection] {
        let mappingCount = HostMapping.load().count
        let hostMappings = TVSettingsSection(items: [
            .page(
                String(localized: "Host Mappings"),
                symbol: TVHostMappingsViewController.symbol,
                value: mappingCount > 0 ? mappingCount.formatted() : nil
            ) {
                TVHostMappingsViewController()
            },
        ])
        return [hostMappings] + resolvers.map(section(for:)) + [fallbackSection]
    }

    // MARK: - Sections

    private func section(for resolver: Resolver) -> TVSettingsSection {
        let mode = resolver.mode()
        var items = [
            TVSettingsItem.choice(
                String(localized: "Resolver"),
                options: DNSMode.allCases.map { (value: $0, title: $0.title, summary: nil) },
                selection: mode
            ) { newValue in
                resolver.setMode(newValue)
                AWNotificationCenter.post(.tunnelSettings)
            },
        ]
        switch mode {
        case .default:
            break
        case .udp:
            items.append(udpItem(value: resolver.udpServer(), set: resolver.setUDPServer))
        case .doh:
            items.append(dohItem(value: resolver.dohURL(), set: resolver.setDoHURL))
        }
        return TVSettingsSection(resolver.title, items: items)
    }

    private var fallbackSection: TVSettingsSection {
        let mode = AWCore.getFallbackDNSMode()
        var items = [
            TVSettingsItem.choice(
                String(localized: "Resolver"),
                options: FallbackDNSMode.allCases.map { (value: $0, title: $0.title, summary: nil) },
                selection: mode
            ) { newValue in
                AWCore.setFallbackDNSMode(newValue)
                AWNotificationCenter.post(.tunnelSettings)
            },
        ]
        if mode == .udp {
            items.append(udpItem(value: AWCore.getFallbackDNSServer(), set: AWCore.setFallbackDNSServer))
        }
        return TVSettingsSection(String(localized: "Fallback"), items: items)
    }

    // MARK: - Servers

    private func udpItem(value: String, set: @escaping (String) -> Void) -> TVSettingsItem {
        .text(
            String(localized: "Server"),
            value: value,
            input: TVSettingsTextInput(keyboardType: .numbersAndPunctuation)
        ) { [weak self] text in
            self?.commit(
                text,
                default: DNSUpstream.defaultUDPServer,
                parse: DNSUpstream.parseUDP,
                set: set
            )
        }
    }

    private func dohItem(value: String, set: @escaping (String) -> Void) -> TVSettingsItem {
        .text(
            String(localized: "URL"),
            value: value,
            input: TVSettingsTextInput(keyboardType: .URL)
        ) { [weak self] text in
            self?.commit(
                text,
                default: DNSUpstream.defaultDoHURL,
                parse: DNSUpstream.parseDoH,
                set: set
            )
        }
    }

    private func commit(
        _ text: String,
        default defaultServer: String,
        parse: (String) -> DNSUpstream?,
        set: (String) -> Void
    ) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let server = trimmed.isEmpty ? defaultServer : trimmed
        guard parse(server) != nil else {
            presentAlert(title: String(localized: "Invalid DNS Server"), message: String(localized: "Enter a valid DNS server."))
            return
        }
        set(server)
        AWNotificationCenter.post(.tunnelSettings)
    }
}
