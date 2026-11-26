//
//  TVGlassButton.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import UIKit

final class TVGlassButton: UIButton {
    private let glassView = UIVisualEffectView()
    private let interactive: Bool
    private let focusedScale: CGFloat

    var contentView: UIView { glassView.contentView }

    init(interactive: Bool, focusedScale: CGFloat) {
        self.interactive = interactive
        self.focusedScale = focusedScale
        super.init(frame: .zero)

        translatesAutoresizingMaskIntoConstraints = false

        glassView.effect = makeEffect()
        glassView.cornerConfiguration = .capsule()
        glassView.isUserInteractionEnabled = false
        glassView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(glassView)

        NSLayoutConstraint.activate([
            glassView.leadingAnchor.constraint(equalTo: leadingAnchor),
            glassView.trailingAnchor.constraint(equalTo: trailingAnchor),
            glassView.topAnchor.constraint(equalTo: topAnchor),
            glassView.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    private func makeEffect() -> UIGlassEffect {
        let effect: UIGlassEffect
        if #available(tvOS 27.0, *) {
            effect = UIGlassEffect(style: .regular)
        } else {
            effect = UIGlassEffect(style: .clear)
        }
        effect.isInteractive = interactive
        effect.tintColor = isFocused ? UIColor.white.withAlphaComponent(0.2) : nil
        return effect
    }

    override func didUpdateFocus(in context: UIFocusUpdateContext, with coordinator: UIFocusAnimationCoordinator) {
        super.didUpdateFocus(in: context, with: coordinator)
        coordinator.addCoordinatedAnimations {
            self.transform = self.isFocused
                ? CGAffineTransform(scaleX: self.focusedScale, y: self.focusedScale)
                : .identity
            self.glassView.effect = self.makeEffect()
        }
    }
}
