//
//  TVCertificatesViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 8/27/26.
//

import UIKit
import AnywhereCore
import AnywhereData

class TVCertificatesViewController: TVSettingsViewController {
    private enum Fingerprint {
        static let edgeLength = 8
        static let groupLength = 4
    }

    private let container: AppContainer
    private lazy var operations = Operations(container: container)

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
        title = String(localized: "Certificates")
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var previewImage: UIImage? {
        UIImage(systemName: "checkmark.seal.fill")
    }

    override var sections: [TVSettingsSection] {
        [
            TVSettingsSection(items: [
                .toggle(
                    String(localized: "Allow Insecure"),
                    symbol: "exclamationmark.shield.fill",
                    summary: String(localized: "This will skip TLS certificate validation, making your connections vulnerable to MITM attacks."),
                    isOn: AWCore.getAllowInsecure()
                ) { [weak self] newValue in
                    self?.requestAllowInsecure(newValue)
                },
            ]),
            TVSettingsSection(String(localized: "Trusted Certificates"), items: certificateItems + [
                .text(
                    String(localized: "Add Certificate"),
                    value: "",
                    input: TVSettingsTextInput(placeholder: String(localized: "SHA-256 Fingerprint"))
                ) { [weak self] fingerprint in
                    self?.addCertificate(fingerprint)
                },
            ]),
        ]
    }

    // MARK: - Certificates

    private var certificateItems: [TVSettingsItem] {
        container.certificateStore.fingerprints.map { fingerprint in
            .value(
                Self.abbreviated(fingerprint),
                id: fingerprint,
                summary: Self.grouped(fingerprint)
            ) { [weak self] in
                self?.operations.certificates.remove(fingerprint)
            }
        }
    }

    private static func abbreviated(_ fingerprint: String) -> String {
        guard fingerprint.count > Fingerprint.edgeLength * 2 else { return fingerprint }
        return "\(fingerprint.prefix(Fingerprint.edgeLength))…\(fingerprint.suffix(Fingerprint.edgeLength))"
    }

    private static func grouped(_ fingerprint: String) -> String {
        stride(from: 0, to: fingerprint.count, by: Fingerprint.groupLength)
            .map { offset in
                let start = fingerprint.index(fingerprint.startIndex, offsetBy: offset)
                let end = fingerprint.index(start, offsetBy: Fingerprint.groupLength, limitedBy: fingerprint.endIndex) ?? fingerprint.endIndex
                return String(fingerprint[start..<end])
            }
            .joined(separator: " ")
    }

    private func addCertificate(_ fingerprint: String) {
        let trimmed = fingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !operations.certificates.add(trimmed) else { return }
        let alert = UIAlertController(
            title: String(localized: "Invalid Fingerprint"),
            message: String(localized: "Invalid fingerprint. Must be a 64-character hex string, or it already exists."),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: String(localized: "OK"), style: .cancel))
        present(alert, animated: true)
    }

    // MARK: - Allow Insecure

    private func requestAllowInsecure(_ value: Bool) {
        guard value else {
            setAllowInsecure(false)
            return
        }
        let alert = UIAlertController(
            title: String(localized: "Allow Insecure"),
            message: String(localized: "This will skip TLS certificate validation, making your connections vulnerable to MITM attacks."),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: String(localized: "Allow Anyway"), style: .destructive) { [weak self] _ in
            self?.setAllowInsecure(true)
        })
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
        present(alert, animated: true)
    }

    private func setAllowInsecure(_ value: Bool) {
        AWCore.setAllowInsecure(value)
        AWNotificationCenter.post(.certificatePolicy)
        setNeedsUpdateProperties()
    }
}
