//
//  TVSettingsSplitViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

final class TVSettingsSplitViewController: UIViewController {
    private enum Metrics {
        static let previewLeading: CGFloat = 90
        static let previewTop: CGFloat = 180
        static let previewWidth: CGFloat = 870
        static let previewHeight: CGFloat = 654
        static let symbolPointSize: CGFloat = 300
        static let summaryFontSize: CGFloat = 29
    }

    private let contentNavigationController: UINavigationController
    private let imageView = UIImageView()
    private let summaryLabel = UILabel()

    init(rootViewController: TVSettingsViewController) {
        contentNavigationController = UINavigationController(rootViewController: rootViewController)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        imageView.translatesAutoresizingMaskIntoConstraints = false
        imageView.contentMode = .center
        imageView.tintColor = UIColor.label.withAlphaComponent(0.25)
        imageView.preferredSymbolConfiguration = UIImage.SymbolConfiguration(pointSize: Metrics.symbolPointSize, weight: .regular)
        view.addSubview(imageView)

        summaryLabel.translatesAutoresizingMaskIntoConstraints = false
        summaryLabel.font = .systemFont(ofSize: Metrics.summaryFontSize, weight: .medium)
        summaryLabel.textColor = UIColor.label.withAlphaComponent(0.5)
        summaryLabel.textAlignment = .center
        summaryLabel.numberOfLines = 0
        view.addSubview(summaryLabel)

        addChild(contentNavigationController)
        contentNavigationController.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(contentNavigationController.view)
        contentNavigationController.didMove(toParent: self)

        NSLayoutConstraint.activate([
            imageView.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: Metrics.previewLeading),
            imageView.topAnchor.constraint(equalTo: view.topAnchor, constant: Metrics.previewTop),
            imageView.widthAnchor.constraint(equalToConstant: Metrics.previewWidth),
            imageView.heightAnchor.constraint(equalToConstant: Metrics.previewHeight),

            summaryLabel.leadingAnchor.constraint(equalTo: imageView.leadingAnchor),
            summaryLabel.trailingAnchor.constraint(equalTo: imageView.trailingAnchor),
            summaryLabel.topAnchor.constraint(equalTo: imageView.bottomAnchor),

            contentNavigationController.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            contentNavigationController.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            contentNavigationController.view.topAnchor.constraint(equalTo: view.topAnchor),
            contentNavigationController.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
    }

    override var preferredFocusEnvironments: [UIFocusEnvironment] {
        [contentNavigationController]
    }

    func setPreview(image: UIImage?, summary: String?) {
        loadViewIfNeeded()
        if imageView.image != image {
            UIView.transition(with: imageView, duration: 0.2, options: .transitionCrossDissolve) {
                self.imageView.image = image
            }
        }
        guard summaryLabel.text != summary else { return }
        UIView.transition(with: summaryLabel, duration: 0.2, options: .transitionCrossDissolve) {
            self.summaryLabel.text = summary
        }
    }
}

extension UIViewController {
    var settingsSplitViewController: TVSettingsSplitViewController? {
        var candidate = parent
        while let current = candidate {
            if let split = current as? TVSettingsSplitViewController { return split }
            candidate = current.parent
        }
        return nil
    }
}
