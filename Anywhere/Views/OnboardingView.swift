//
//  OnboardingView.swift
//  Anywhere
//
//  Created by NodePassProject on 3/9/26.
//

import Foundation
import SwiftUI
import AnywhereCore
import AnywhereData

struct OnboardingView: View {
    private enum Page: Int, CaseIterable {
        case countryBypass
        case adBlock
        case powerMode
    }

    private static let maximumBottomBarWidth: CGFloat = 480
    private static let symbolHeight: CGFloat = 64

    @Environment(\.dismiss) private var dismiss
    @Environment(AppSettings.self) private var appSettings
    @Environment(Operations.self) private var operations
    @Environment(RoutingRuleSetStore.self) private var ruleSetStore

    @State private var bypassCountryCode = AWCore.getBypassCountryCode()
    @State private var currentPage = Page.countryBypass
    @State private var adBlockEnabled = false
    @State private var powerMode = AWCore.getPowerMode()

    var body: some View {
        pages
            .interactiveDismissDisabled()
            .onAppear {
                if let country = CountryBypassCatalog.shared.suggestedCountryCode() {
                    bypassCountryCode = country
                }
            }
    }

    @ViewBuilder
    private var pages: some View {
        let content = ZStack {
            switch currentPage {
            case .countryBypass: countryBypassPage
            case .adBlock: adBlockPage
            case .powerMode: powerModePage
            }
        }
        .animation(.default, value: currentPage)
        .background(Color(.systemGroupedBackground))

        if #available(iOS 26.0, *) {
            content.safeAreaBar(edge: .bottom) {
                bottomBar
            }
        } else {
            content.safeAreaInset(edge: .bottom) {
                bottomBar
                    .background(.bar)
            }
        }
    }

    // MARK: - Bottom Bar

    private var bottomBar: some View {
        HStack(spacing: 12) {
            if let previousPage = Page(rawValue: currentPage.rawValue - 1) {
                barButton("Back", isProminent: false) {
                    currentPage = previousPage
                }
            }

            barButton(currentPage == Page.allCases.last ? "Get Started" : "Next", isProminent: true) {
                if let nextPage = Page(rawValue: currentPage.rawValue + 1) {
                    currentPage = nextPage
                } else {
                    finishOnboarding()
                }
            }
        }
        .frame(maxWidth: Self.maximumBottomBarWidth)
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }

    @ViewBuilder
    private func barButton(_ title: LocalizedStringKey, isProminent: Bool, action: @escaping () -> Void) -> some View {
        let button = Button(action: action) {
            Text(title)
                .fontWeight(isProminent ? .semibold : .medium)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
        }

        if #available(iOS 26.0, *) {
            if isProminent {
                button.buttonStyle(.glassProminent)
            } else {
                button.buttonStyle(.glass)
            }
        } else {
            if isProminent {
                button.buttonStyle(.borderedProminent)
            } else {
                button.buttonStyle(.bordered)
            }
        }
    }

    // MARK: - Page Header

    private func pageHeader(symbol: String, title: LocalizedStringKey, description: LocalizedStringKey) -> some View {
        VStack(spacing: 16) {
            Image(systemName: symbol)
                .font(.system(size: 56))
                .foregroundStyle(Color.accentColor)
                .frame(height: Self.symbolHeight)

            VStack(spacing: 8) {
                Text(title)
                    .font(.title.bold())
                    .foregroundStyle(Color(.label))
                Text(description)
                    .font(.subheadline)
                    .foregroundStyle(Color(.secondaryLabel))
            }
        }
        .multilineTextAlignment(.center)
        .textCase(nil)
        .frame(maxWidth: .infinity)
        .padding(.top, 24)
        .padding(.bottom, 16)
    }

    // MARK: - Page 1: Country Bypass

    private var countryBypassPage: some View {
        List {
            Section {
                countryRow(title: Text("Disable"), code: "")
                ForEach(CountryBypassCatalog.shared.supportedCountryCodes, id: \.self) { code in
                    let name = Locale.current.localizedString(forRegionCode: code) ?? code
                    countryRow(title: Text(verbatim: "\(flag(for: code)) \(name)"), code: code)
                }
            } header: {
                pageHeader(
                    symbol: "globe.americas.fill",
                    title: "Country Bypass",
                    description: "Route traffic to your home country directly, bypassing the proxy for faster local access."
                )
            }
        }
    }

    private func countryRow(title: Text, code: String) -> some View {
        Button {
            bypassCountryCode = code
        } label: {
            HStack {
                title
                    .foregroundStyle(.primary)
                Spacer()
                if bypassCountryCode == code {
                    Image(systemName: "checkmark")
                        .fontWeight(.semibold)
                        .foregroundStyle(Color.accentColor)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(bypassCountryCode == code ? .isSelected : [])
    }

    // MARK: - Page 2: AD Block

    private var adBlockPage: some View {
        List {
            Section {
                Toggle("Block Advertisements", isOn: $adBlockEnabled)
            } header: {
                pageHeader(
                    symbol: "shield.checkered",
                    title: "Block Advertisements",
                    description: "Block ads and trackers at the network level for a cleaner browsing experience."
                )
            }
        }
    }

    // MARK: - Page 3: Power Mode

    private var powerModePage: some View {
        List {
            Section {
                PowerModePicker(selection: $powerMode)
                    .padding(.vertical, 4)
            } header: {
                pageHeader(
                    symbol: "bolt.fill",
                    title: "Power Mode",
                    description: "Choose between higher peak performance and better energy efficiency."
                )
            }
        }
    }

    // MARK: - Actions

    private func finishOnboarding() {
        if DeviceCensorship.isChinaDevice {
            triggerNetworkPermission()
        }
        
        if adBlockEnabled {
            if let adBlock = ruleSetStore.adBlockRuleSet {
                operations.routingRuleSets.updateAssignment(adBlock, configurationId: "REJECT")
            }
        }
        
        operations.routingRuleSets.setBypassCountryCode(bypassCountryCode)
        appSettings.powerMode = powerMode

        AWCore.setOnboardingCompleted(true)

        dismiss()
    }

    // MARK: - Helpers

    private func flag(for countryCode: String) -> String {
        String(countryCode.unicodeScalars.compactMap {
            UnicodeScalar(127397 + $0.value)
        }.map(Character.init))
    }
    
    private func triggerNetworkPermission() {
        guard let url = URL(string: "https://captive.apple.com") else { return }
        Task { _ = try? await URLSession.shared.data(from: url) }
    }
}
