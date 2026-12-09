//
//  ToolboxView.swift
//  Anywhere
//
//  Created by NodePassProject on 8/29/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct ToolboxView: View {
    @Environment(AppSettings.self) private var settings

    private static let horizontalPadding: CGFloat = 20
    private static let sectionSpacing: CGFloat = 26

    @State private var availableWidth: CGFloat?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Self.sectionSpacing) {
                    if settings.showVoyagerCard {
                        VoyagerMemberCard()
                            .background(VoyagerCardBackground())
                            .clipShape(RoundedRectangle(cornerRadius: ToolCard.cornerRadius))
                    }

                    if let availableWidth {
                        let columns = Self.columnCount(for: availableWidth)
                        let cardWidth = Self.cardWidth(for: availableWidth, columns: columns)
                        ForEach(ToolSection.allCases) { section in
                            VStack(alignment: .leading, spacing: StatCardSize.spacing) {
                                Text(section.title)
                                    .font(.headline)
                                    .foregroundStyle(.secondary)
                                    .padding(.leading, 4)

                                Grid(horizontalSpacing: StatCardSize.spacing, verticalSpacing: StatCardSize.spacing) {
                                    ForEach(Self.rows(section.tools, columns: columns), id: \.self) { row in
                                        GridRow {
                                            ForEach(row) { tool in
                                                NavigationLink {
                                                    destination(for: tool)
                                                } label: {
                                                    ToolCard(tool: tool, width: cardWidth)
                                                }
                                                .buttonStyle(ToolCardButtonStyle())
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .onGeometryChange(for: CGFloat.self) { proxy in
                    proxy.size.width
                } action: { width in
                    availableWidth = width
                }
                .padding(.top, 8)
                .padding(.bottom, 28)
                .padding(.horizontal, Self.horizontalPadding)
            }
            .containerBackground(.clear, for: .navigation)
            .navigationTitle("Toolbox")
        }
        .background(
            BackgroundGradient()
                .ignoresSafeArea()
        )
    }

    // MARK: - Layout

    private static func columnCount(for width: CGFloat) -> Int {
        max(2, StatCardSize.columnCount(fitting: width))
    }

    private static func cardWidth(for width: CGFloat, columns: Int) -> CGFloat {
        ((width - CGFloat(columns - 1) * StatCardSize.spacing) / CGFloat(columns)).rounded(.down)
    }

    private static func rows(_ tools: [Tool], columns: Int) -> [[Tool]] {
        stride(from: 0, to: tools.count, by: columns).map { start in
            Array(tools[start..<min(start + columns, tools.count)])
        }
    }

    // MARK: - Destinations

    @ViewBuilder
    private func destination(for tool: Tool) -> some View {
        switch tool {
        case .energy:
            EnergyView()
        case .data:
            DataView()
        case .personalization:
            PersonalizationView()
        case .tunnel:
            TunnelView()
        case .purify:
            PurifyView()
        case .routing:
            RoutingView()
        case .mitm:
            MITMView()
        case .modules:
            ModulesView()
        case .trustedCertificates:
            TrustedCertificatesView()
        case .scenarioMode:
            ScenarioModeView()
        case .diagnosis:
            DiagnosisView()
        case .about:
            AboutView()
        }
    }
}

// MARK: - Card

private struct ToolCard: View {
    let tool: Tool
    let width: CGFloat

    @Environment(\.colorScheme) private var colorScheme
    @Environment(AppSettings.self) private var settings

    static let cornerRadius: CGFloat = 24

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Image(systemName: tool.symbol)
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(Color.white.gradient)
                .frame(width: 38, height: 38)
                .background(tool.tint.gradient, in: RoundedRectangle(cornerRadius: 11, style: .continuous))

            Text(tool.name)
                .font(.headline)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
                .padding(.top, 14)
        }
        .padding(16)
        .frame(width: width, alignment: .topLeading)
        .frame(maxHeight: .infinity, alignment: .topLeading)
        .background(background, in: RoundedRectangle(cornerRadius: Self.cornerRadius))
        .contentShape(RoundedRectangle(cornerRadius: Self.cornerRadius))
    }

    private var background: Color {
        let data = colorScheme == .light
            ? settings.statCardBackgroundLightData
            : settings.statCardBackgroundDarkData
        return data.flatMap(Color.init(archivedData:)) ?? .statCardBackground
    }
}

private struct ToolCardButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.snappy(duration: 0.2), value: configuration.isPressed)
    }
}
