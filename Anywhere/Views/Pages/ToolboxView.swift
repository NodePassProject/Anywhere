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
    private static let cardSpacing: CGFloat = 10
    private static let columns = [GridItem(.adaptive(minimum: 160), spacing: cardSpacing)]

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Self.sectionSpacing) {
                    if settings.showVoyagerCard {
                        VoyagerMemberCard()
                            .background(VoyagerCardBackground())
                            .clipShape(RoundedRectangle(cornerRadius: ToolCard.cornerRadius))
                    }

                    ForEach(ToolSection.allCases) { section in
                        VStack(alignment: .leading, spacing: Self.cardSpacing) {
                            Text(section.title)
                                .font(.headline)
                                .foregroundStyle(.secondary)
                                .padding(.leading, 4)

                            LazyVGrid(columns: Self.columns, alignment: .leading, spacing: Self.cardSpacing) {
                                ForEach(section.tools) { tool in
                                    NavigationLink {
                                        destination(for: tool)
                                    } label: {
                                        ToolCard(tool: tool)
                                    }
                                    .buttonStyle(ToolCardButtonStyle())
                                }
                            }
                        }
                    }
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
        .frame(maxWidth: .infinity, alignment: .topLeading)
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
