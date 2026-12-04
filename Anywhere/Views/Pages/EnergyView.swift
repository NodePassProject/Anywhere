//
//  EnergyView.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct EnergyView: View {
    @Environment(AppSettings.self) private var appSettings
    @Environment(TunnelController.self) private var tunnelController

    var body: some View {
        @Bindable var appSettings = appSettings
        NavigationStack {
            List {
                Section("Power Mode") {
                    PowerModePicker(selection: $appSettings.powerMode)
                        .disabled(tunnelController.pendingReconnect)
                        .padding(.vertical, 4)
                }
            }
            .navigationTitle("Energy")
        }
    }
}
