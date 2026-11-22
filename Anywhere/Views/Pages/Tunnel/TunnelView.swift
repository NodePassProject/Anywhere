//
//  TunnelView.swift
//  Anywhere
//
//  Created by NodePassProject on 8/21/26.
//

import SwiftUI
import WidgetKit
import AnywhereCore
import AnywhereData

struct TunnelView: View {
    @Environment(AppSettings.self) private var appSettings
    @Environment(TunnelController.self) private var tunnelController
    
    var body: some View {
        @Bindable var appSettings = appSettings
        NavigationStack {
            List {
                Section {
                    Toggle(isOn: $appSettings.alwaysOnEnabled) {
                        TextWithColorfulIcon(title: "Always On", systemName: "poweron", foregroundStyle: .white, backgroundStyle: .green.gradient)
                    }
                    .disabled(tunnelController.pendingReconnect)
                    NavigationLink {
                        TunnelScopeView()
                    } label: {
                        TextWithColorfulIcon(title: "Tunnel Scope", systemName: "scope", foregroundStyle: .white, backgroundStyle: .blue.gradient)
                    }
                }
                
                Section {
                    NavigationLink {
                        SyntheticAddressingView()
                    } label: {
                        TextWithColorfulIcon(title: "Synthetic Addressing", systemName: "envelope.front", foregroundStyle: .white, backgroundStyle: .blue.gradient)
                    }
                    
                    NavigationLink {
                        DNSSettingsView()
                    } label: {
                        TextWithColorfulIcon(title: "DNS", systemName: "rectangle.and.text.magnifyingglass", foregroundStyle: .white, backgroundStyle: .blue.gradient)
                    }
                }

                Section {
                    Picker(selection: $appSettings.proxyMode) {
                        ForEach(ProxyMode.allCases, id: \.self) { mode in
                            Text(mode.title).tag(mode)
                        }
                    } label: {
                        TextWithColorfulIcon(title: "Mode", systemName: "gearshape.2.fill", foregroundStyle: .white, backgroundStyle: .purple.gradient)
                    }
                    .onChange(of: appSettings.proxyMode) {
                        ControlCenter.shared.reloadControls(ofKind: "com.argsment.Anywhere.Widget.GlobalModeToggle")
                        ControlCenter.shared.reloadControls(ofKind: "com.argsment.Anywhere.Widget.DirectModeToggle")
                    }
                } footer: {
                    if let summary = appSettings.proxyMode.summary {
                        Text(summary)
                    }
                }
            }
            .navigationTitle("Tunnel")
        }
    }
}
