//
//  TVProxyImporter.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit
import Observation
import AnywhereCore
import AnywhereData

@Observable
final class TVProxyImporter: NSObject, UITextFieldDelegate {
    private final class InputField: UITextField {
        override var canBecomeFocused: Bool { false }
    }

    private(set) var isImporting = false

    @ObservationIgnored var onImport: ((ProxyConfiguration) -> Void)?

    @ObservationIgnored private let container: AppContainer
    @ObservationIgnored private lazy var operations = Operations(container: container)
    @ObservationIgnored private weak var presenter: UIViewController?
    @ObservationIgnored private let inputField = InputField()
    @ObservationIgnored private var committedText: String?

    init(container: AppContainer, presenter: UIViewController) {
        self.container = container
        self.presenter = presenter
        super.init()

        inputField.delegate = self
        inputField.alpha = 0
        inputField.placeholder = String(localized: "Supports proxy, subscription and Clash links")
        inputField.keyboardType = .URL
        inputField.autocorrectionType = .no
        inputField.autocapitalizationType = .none
        inputField.returnKeyType = .done
    }

    // MARK: - Text Input

    func begin(link: String = "") {
        guard !isImporting, let presenter else { return }
        if inputField.superview !== presenter.view {
            presenter.view.addSubview(inputField)
        }
        inputField.text = link
        inputField.becomeFirstResponder()
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        committedText = textField.text ?? ""
        textField.resignFirstResponder()
        return true
    }

    func textFieldDidEndEditing(_ textField: UITextField) {
        let text = committedText
        committedText = nil
        guard let text else { return }
        performAfterKeyboardDismissal { [weak self] in
            self?.importLink(text)
        }
    }

    private func performAfterKeyboardDismissal(_ work: @escaping () -> Void) {
        guard let coordinator = presenter?.presentedViewController?.transitionCoordinator else {
            work()
            return
        }
        coordinator.animate(alongsideTransition: nil) { _ in
            work()
        }
    }

    // MARK: - Import

    private func importLink(_ entered: String) {
        var link = entered.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !isImporting, !link.isEmpty else { return }

        if let embedded = DeepLinkManager.extractAddProxyLink(from: link) {
            link = embedded
        }

        if ProxyConfiguration.canParseURL(link) {
            do {
                let configuration = try ProxyConfiguration.parse(url: link)
                operations.configurations.add(configuration)
                finish(with: configuration)
            } catch {
                presentFailure(error.localizedDescription, link: entered)
            }
            return
        }

        isImporting = true
        Task {
            do {
                let result = try await SubscriptionFetcher.fetch(url: link)
                let subscription = Subscription(
                    name: result.name ?? URL(string: link)?.host ?? String(localized: "Subscription"),
                    url: link,
                    lastUpdate: Date(),
                    upload: result.upload,
                    download: result.download,
                    total: result.total,
                    expire: result.expire,
                    iconLight: result.iconLight,
                    iconDark: result.iconDark
                )
                operations.subscriptions.add(subscription, result: result)
                isImporting = false
                if let first = container.configurationStore.configurations(for: subscription).first {
                    finish(with: first)
                }
            } catch {
                isImporting = false
                presentFailure(error.localizedDescription, link: entered)
            }
        }
    }

    private func finish(with configuration: ProxyConfiguration) {
        operations.selection.selectIfNone(configuration)
        onImport?(configuration)
    }

    private func presentFailure(_ message: String, link: String) {
        guard let presenter, presenter.viewIfLoaded?.window != nil, presenter.presentedViewController == nil else { return }
        let alert = UIAlertController(title: String(localized: "Import Failed"), message: message, preferredStyle: .alert)
        let edit = UIAlertAction(title: String(localized: "Edit"), style: .default) { [weak self] _ in
            self?.begin(link: link)
        }
        alert.addAction(edit)
        alert.addAction(UIAlertAction(title: String(localized: "Cancel"), style: .cancel))
        alert.preferredAction = edit
        presenter.present(alert, animated: true)
    }
}
