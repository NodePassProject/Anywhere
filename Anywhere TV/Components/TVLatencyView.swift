//
//  TVLatencyView.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit
import AnywhereCore
import AnywhereData

final class TVLatencyView: UIStackView {
    private let label = UILabel()
    private let indicator = UIActivityIndicatorView(style: .medium)

    var latency: LatencyResult? {
        didSet { update() }
    }

    var secondaryColor: UIColor = .secondaryLabel {
        didSet { update() }
    }

    init() {
        super.init(frame: .zero)
        axis = .horizontal
        alignment = .center
        setContentHuggingPriority(.required, for: .horizontal)
        setContentCompressionResistancePriority(.required, for: .horizontal)

        label.font = .monospacedDigitSystemFont(ofSize: 22, weight: .medium)
        indicator.hidesWhenStopped = true

        addArrangedSubview(indicator)
        addArrangedSubview(label)
        update()
    }

    @available(*, unavailable)
    required init(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private func update() {
        indicator.color = secondaryColor
        switch latency {
        case nil:
            label.isHidden = true
            indicator.stopAnimating()
        case .testing:
            label.isHidden = true
            indicator.startAnimating()
        case .success(let ms):
            indicator.stopAnimating()
            label.isHidden = false
            label.text = Formatting.formatMilliseconds(ms)
            label.textColor = ms < 300 ? .systemGreen : ms < 500 ? .systemOrange : .systemRed
        case .failed:
            indicator.stopAnimating()
            label.isHidden = false
            label.text = String(localized: "timeout")
            label.textColor = secondaryColor
        case .insecure:
            indicator.stopAnimating()
            label.isHidden = false
            label.text = String(localized: "insecure")
            label.textColor = secondaryColor
        }
    }
}
