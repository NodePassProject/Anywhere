//
//  PowerModePicker.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import SwiftUI
import AnywhereCore

struct PowerModePicker: View {
    private static let maximumCardWidth: CGFloat = 260

    @Binding var selection: PowerMode

    var body: some View {
        HStack(spacing: 12) {
            ForEach(PowerMode.allCases, id: \.self) { mode in
                PowerModeCard(mode: mode, isSelected: mode == selection) {
                    selection = mode
                }
                .frame(maxWidth: Self.maximumCardWidth)
            }
        }
        .frame(maxWidth: .infinity)
    }
}

private struct PowerModeCard: View {
    let mode: PowerMode
    let isSelected: Bool
    let action: () -> Void

    private static let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 6) {
                    Image(systemName: mode.symbol)
                        .font(.headline)
                        .foregroundStyle(mode.tint.gradient)
                    Text(mode.title)
                        .font(.headline)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                    Spacer(minLength: 4)
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isSelected ? AnyShapeStyle(Color.accentColor) : AnyShapeStyle(.tertiary))
                }
                VStack(alignment: .leading, spacing: 8) {
                    PowerModeMeter(title: "Peak Performance", value: mode.peakPerformance, tint: .blue)
                    PowerModeMeter(title: "Energy Efficiency", value: mode.energyEfficiency, tint: .green)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(isSelected ? 0.5 : 0.25), in: Self.shape)
            .overlay {
                Self.shape.strokeBorder(Color.accentColor, lineWidth: 2)
                    .opacity(isSelected ? 1 : 0)
            }
            .contentShape(Self.shape)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(mode.title)
        .accessibilityValue(accessibilityValue)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var accessibilityValue: String {
        let performance = mode.peakPerformance.formatted(.percent.precision(.fractionLength(0)))
        let efficiency = mode.energyEfficiency.formatted(.percent.precision(.fractionLength(0)))
        return "\(String(localized: "Peak Performance")) \(performance), \(String(localized: "Energy Efficiency")) \(efficiency)"
    }
}

private struct PowerModeMeter: View {
    let title: LocalizedStringKey
    let value: Double
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Capsule()
                .fill(.quaternary)
                .frame(height: 6)
                .overlay(alignment: .leading) {
                    GeometryReader { proxy in
                        Capsule()
                            .fill(tint.gradient)
                            .frame(width: proxy.size.width * value)
                    }
                }
        }
    }
}

private extension PowerMode {
    var symbol: String {
        switch self {
        case .blaze: "flame.fill"
        case .breeze: "wind"
        }
    }

    var tint: Color {
        switch self {
        case .blaze: .orange
        case .breeze: .teal
        }
    }

    var peakPerformance: Double {
        switch self {
        case .blaze: 1
        case .breeze: 0.5
        }
    }

    var energyEfficiency: Double {
        switch self {
        case .blaze: 0.35
        case .breeze: 1
        }
    }
}
