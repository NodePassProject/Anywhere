//
//  TVLaunchpadViewController.swift
//  Anywhere
//
//  Created by NodePassProject on 3/19/26.
//

import UIKit
import NetworkExtension
import AnywhereCore
import AnywhereData

class TVLaunchpadViewController: UIViewController {

    // MARK: - Properties

    private let container: AppContainer
    private lazy var operations = Operations(container: container)
    private var tunnel: TunnelController { container.tunnel }
    private var selection: ProxySelection { container.selection }

    init(container: AppContainer) {
        self.container = container
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private let gradientLayer = CAGradientLayer()

    private let contentStack = UIStackView()

    private let powerButton = TVGlassButton(interactive: false, focusedScale: 1.1)
    private let powerIcon = UIImageView()
    private let powerIndicator = UIView()
    private let activityIndicator = UIActivityIndicatorView(style: .large)

    private let statusLabel = UILabel()

    private let configButton = TVGlassButton(interactive: true, focusedScale: 1.06)
    private let configIcon = UIImageView()
    private let configNameLabel = UILabel()
    private let configChevron = UIImageView()

    private let emptyButton = TVGlassButton(interactive: true, focusedScale: 1.06)
    private let emptyIcon = UIImageView()
    private let emptyActivityIndicator = UIActivityIndicatorView(style: .medium)

    private lazy var importer = TVProxyImporter(container: container, presenter: self)

    private var isConnected: Bool { tunnel.rawStatus == .connected }
    private var isTransitioning: Bool { tunnel.rawStatus.isTransitioning }
    private var isPowerButtonDisabled: Bool {
        container.configurationStore.hasConfigurations && (!tunnel.isManagerReady || isTransitioning)
    }

    // MARK: - Lifecycle

    override func viewDidLoad() {
        super.viewDidLoad()
        setupGradient()
        setupPowerButton()
        setupStatusLabel()
        setupConfigCard()
        setupEmptyCard()
        setupLayout()
        updateUI()
        registerForTraitChanges([UITraitUserInterfaceStyle.self]) { (self: Self, _) in
            self.updateGradientColors()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        gradientLayer.frame = view.bounds
    }

    // MARK: - Gradient

    private func setupGradient() {
        gradientLayer.startPoint = CGPoint(x: 0.5, y: 0)
        gradientLayer.endPoint = CGPoint(x: 0.5, y: 1)
        view.layer.insertSublayer(gradientLayer, at: 0)
        updateGradientColors()
    }

    private func updateGradientColors() {
        gradientLayer.colors = [UIColor.homeBackgroundStart, UIColor.homeBackgroundEnd].map {
            $0.resolvedColor(with: traitCollection).cgColor
        }
    }

    // MARK: - Power Button

    private func setupPowerButton() {
        powerButton.addTarget(self, action: #selector(powerButtonTapped), for: .primaryActionTriggered)

        let iconConfig = UIImage.SymbolConfiguration(pointSize: 104, weight: .light)
        powerIcon.image = UIImage(systemName: "power", withConfiguration: iconConfig)
        powerIcon.contentMode = .scaleAspectFit
        powerIcon.tintColor = .label
        powerIcon.translatesAutoresizingMaskIntoConstraints = false
        powerButton.contentView.addSubview(powerIcon)

        powerIndicator.layer.cornerRadius = 6
        powerIndicator.translatesAutoresizingMaskIntoConstraints = false
        powerButton.contentView.addSubview(powerIndicator)

        activityIndicator.hidesWhenStopped = true
        activityIndicator.color = .label
        activityIndicator.translatesAutoresizingMaskIntoConstraints = false
        powerButton.contentView.addSubview(activityIndicator)

        NSLayoutConstraint.activate([
            powerButton.widthAnchor.constraint(equalToConstant: 300),
            powerButton.heightAnchor.constraint(equalToConstant: 300),
            powerIcon.centerXAnchor.constraint(equalTo: powerButton.centerXAnchor),
            powerIcon.centerYAnchor.constraint(equalTo: powerButton.centerYAnchor),
            powerIndicator.widthAnchor.constraint(equalToConstant: 12),
            powerIndicator.heightAnchor.constraint(equalToConstant: 12),
            powerIndicator.centerXAnchor.constraint(equalTo: powerButton.centerXAnchor),
            powerIndicator.centerYAnchor.constraint(equalTo: powerButton.centerYAnchor, constant: 97),
            activityIndicator.centerXAnchor.constraint(equalTo: powerButton.centerXAnchor),
            activityIndicator.centerYAnchor.constraint(equalTo: powerButton.centerYAnchor),
        ])
    }

    // MARK: - Status Label

    private func setupStatusLabel() {
        statusLabel.font = .systemFont(ofSize: 44, weight: .medium)
        statusLabel.textAlignment = .center
        statusLabel.textColor = .secondaryLabel
        statusLabel.translatesAutoresizingMaskIntoConstraints = false
    }

    // MARK: - Config Card

    private func setupConfigCard() {
        configButton.addTarget(self, action: #selector(configCardTapped), for: .primaryActionTriggered)

        let configIconConfig = UIImage.SymbolConfiguration(pointSize: 30, weight: .medium)
        configIcon.image = UIImage(named: "anywhere.fill", in: nil, with: configIconConfig)
        configIcon.tintColor = .label
        configIcon.setContentHuggingPriority(.required, for: .horizontal)
        configIcon.translatesAutoresizingMaskIntoConstraints = false

        configNameLabel.font = .systemFont(ofSize: 38, weight: .medium)
        configNameLabel.textColor = .label
        configNameLabel.translatesAutoresizingMaskIntoConstraints = false

        let chevronConfig = UIImage.SymbolConfiguration(pointSize: 20, weight: .semibold)
        configChevron.image = UIImage(systemName: "chevron.up.chevron.down", withConfiguration: chevronConfig)
        configChevron.tintColor = UIColor.label.withAlphaComponent(0.7)
        configChevron.setContentHuggingPriority(.required, for: .horizontal)
        configChevron.translatesAutoresizingMaskIntoConstraints = false

        let cardContent = UIStackView(arrangedSubviews: [configIcon, configNameLabel, configChevron])
        cardContent.spacing = 16
        cardContent.alignment = .center
        cardContent.translatesAutoresizingMaskIntoConstraints = false
        cardContent.isUserInteractionEnabled = false
        configButton.contentView.addSubview(cardContent)

        NSLayoutConstraint.activate([
            cardContent.leadingAnchor.constraint(equalTo: configButton.leadingAnchor, constant: 40),
            cardContent.trailingAnchor.constraint(equalTo: configButton.trailingAnchor, constant: -40),
            cardContent.topAnchor.constraint(equalTo: configButton.topAnchor, constant: 24),
            cardContent.bottomAnchor.constraint(equalTo: configButton.bottomAnchor, constant: -24),
        ])
    }

    // MARK: - Empty Card

    private func setupEmptyCard() {
        emptyButton.addTarget(self, action: #selector(addConfigTapped), for: .primaryActionTriggered)

        let plusConfig = UIImage.SymbolConfiguration(pointSize: 30, weight: .medium)
        emptyIcon.image = UIImage(systemName: "plus.circle.fill", withConfiguration: plusConfig)
        emptyIcon.tintColor = .systemBlue
        emptyIcon.setContentHuggingPriority(.required, for: .horizontal)

        emptyActivityIndicator.hidesWhenStopped = true
        emptyActivityIndicator.color = .label
        emptyActivityIndicator.setContentHuggingPriority(.required, for: .horizontal)

        let addLabel = UILabel()
        addLabel.text = String(localized: "Add a Configuration")
        addLabel.font = .systemFont(ofSize: 38, weight: .medium)
        addLabel.textColor = .label

        let emptyChevronConfig = UIImage.SymbolConfiguration(pointSize: 20, weight: .semibold)
        let rightChevron = UIImageView(image: UIImage(systemName: "chevron.right", withConfiguration: emptyChevronConfig))
        rightChevron.tintColor = .tertiaryLabel
        rightChevron.setContentHuggingPriority(.required, for: .horizontal)

        let spacer = UIView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let content = UIStackView(arrangedSubviews: [emptyIcon, emptyActivityIndicator, addLabel, spacer, rightChevron])
        content.spacing = 16
        content.alignment = .center
        content.translatesAutoresizingMaskIntoConstraints = false
        content.isUserInteractionEnabled = false
        emptyButton.contentView.addSubview(content)

        NSLayoutConstraint.activate([
            content.leadingAnchor.constraint(equalTo: emptyButton.leadingAnchor, constant: 40),
            content.trailingAnchor.constraint(equalTo: emptyButton.trailingAnchor, constant: -40),
            content.topAnchor.constraint(equalTo: emptyButton.topAnchor, constant: 24),
            content.bottomAnchor.constraint(equalTo: emptyButton.bottomAnchor, constant: -24),
        ])
    }

    // MARK: - Layout

    private func setupLayout() {
        let leftStack = UIStackView(arrangedSubviews: [powerButton, statusLabel])
        leftStack.axis = .vertical
        leftStack.alignment = .center
        leftStack.spacing = 40
        leftStack.translatesAutoresizingMaskIntoConstraints = false

        let leftContainer = UIView()
        leftContainer.translatesAutoresizingMaskIntoConstraints = false
        leftContainer.addSubview(leftStack)

        let rightStack = UIStackView(arrangedSubviews: [configButton, emptyButton])
        rightStack.axis = .vertical
        rightStack.alignment = .center
        rightStack.spacing = 28
        rightStack.translatesAutoresizingMaskIntoConstraints = false

        let rightContainer = UIView()
        rightContainer.translatesAutoresizingMaskIntoConstraints = false
        rightContainer.addSubview(rightStack)

        view.addSubview(leftContainer)
        view.addSubview(rightContainer)

        NSLayoutConstraint.activate([
            leftContainer.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            leftContainer.widthAnchor.constraint(equalTo: view.widthAnchor, multiplier: 0.5),
            leftContainer.topAnchor.constraint(equalTo: view.topAnchor),
            leftContainer.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            leftStack.centerXAnchor.constraint(equalTo: leftContainer.centerXAnchor),
            leftStack.centerYAnchor.constraint(equalTo: leftContainer.centerYAnchor),

            rightContainer.leadingAnchor.constraint(equalTo: leftContainer.trailingAnchor),
            rightContainer.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            rightContainer.topAnchor.constraint(equalTo: view.topAnchor),
            rightContainer.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            rightStack.centerXAnchor.constraint(equalTo: rightContainer.centerXAnchor),
            rightStack.centerYAnchor.constraint(equalTo: rightContainer.centerYAnchor),

            configButton.widthAnchor.constraint(equalToConstant: 620),
            emptyButton.widthAnchor.constraint(equalToConstant: 620),
        ])
    }

    // MARK: - Bindings

    override func updateProperties() {
        super.updateProperties()
        updatePowerButton()
        updateStatusLabel()
        updateConfigCard()
        updateEmptyCard()

        if let startError = tunnel.startError {
            tunnel.startError = nil
            presentStartError(startError)
        }
    }

    private func presentStartError(_ message: String) {
        let alert = UIAlertController(title: "VPN Error", message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default))
        present(alert, animated: true)
    }

    // MARK: - UI Updates

    private func updateUI() {
        updatePowerButton()
        updateStatusLabel()
        updateConfigCard()
    }

    private func updatePowerButton() {
        powerIcon.alpha = isPowerButtonDisabled ? 0.5 : 1.0

        if isTransitioning {
            powerIcon.isHidden = true
            activityIndicator.startAnimating()
        } else {
            powerIcon.isHidden = false
            activityIndicator.stopAnimating()
        }

        let indicatorColor: UIColor
        if isConnected {
            indicatorColor = .systemGreen
        } else if isTransitioning {
            indicatorColor = .systemOrange
        } else {
            indicatorColor = UIColor.systemGray.withAlphaComponent(0.8)
        }
        UIView.animate(withDuration: 0.6, delay: 0, options: [.curveEaseInOut, .beginFromCurrentState]) {
            self.powerIndicator.backgroundColor = indicatorColor
        }
    }

    private func updateStatusLabel() {
        statusLabel.text = tunnel.status.localizedText
    }

    private func updateConfigCard() {
        let hasConfig = selection.selectedConfiguration != nil
        configButton.isHidden = !hasConfig
        emptyButton.isHidden = hasConfig

        if let configuration = selection.selectedConfiguration {
            configNameLabel.text = configuration.name
        }
    }

    private func updateEmptyCard() {
        let isImporting = importer.isImporting
        emptyIcon.isHidden = isImporting
        if isImporting {
            emptyActivityIndicator.startAnimating()
        } else {
            emptyActivityIndicator.stopAnimating()
        }
    }

    // MARK: - Actions

    @objc private func powerButtonTapped() {
        guard !isPowerButtonDisabled else { return }
        guard container.configurationStore.hasConfigurations else {
            addConfigTapped()
            return
        }
        operations.tunnel.toggle()
    }

    @objc private func configCardTapped() {
        let proxies = TVProxiesPageViewController(container: container)
        let nav = UINavigationController(rootViewController: proxies)
        nav.modalPresentationStyle = .fullScreen
        present(nav, animated: true)
    }

    @objc private func addConfigTapped() {
        importer.begin()
    }

    // MARK: - Focus

    override var preferredFocusEnvironments: [UIFocusEnvironment] {
        [powerButton]
    }
}
