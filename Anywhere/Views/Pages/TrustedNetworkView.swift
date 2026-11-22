//
//  TrustedNetworkView.swift
//  Anywhere
//
//  Created by NodePassProject on 6/23/26.
//

import SwiftUI
import NetworkExtension
import AnywhereCore
import AnywhereData

private struct TrustedSSIDDraft: Identifiable, Equatable {
    let id = UUID()
    var value: String
}

struct TrustedNetworkView: View {
    @Environment(\.editMode) private var editMode
    @Environment(AppSettings.self) private var settings

    @State private var ssidDrafts: [TrustedSSIDDraft] = []
    @State private var currentSSID: String?
    
    private var isEditing: Bool { editMode?.wrappedValue.isEditing == true }
    
    private var trimmedSSIDs: [String] {
        ssidDrafts
            .map { $0.value.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }
    
    var body: some View {
        NavigationStack {
            @Bindable var settings = settings
            Form {
                Section {
                    Picker("Mode", selection: $settings.trustedNetworkProxyMode) {
                        ForEach([ProxyMode.direct, ProxyMode.strictDirect], id: \.self) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                } footer: {
                    Text("The mode Anywhere switches to on trusted networks.")
                }

                Section {
                    Toggle("Always Trust Cellular", isOn: $settings.alwaysTrustCellular)
                } footer: {
                    Text("When using cellular data, switch to the mode for trusted networks.")
                }
                
                Section {
                    Toggle("Always Untrust Cellular", isOn: $settings.alwaysUntrustCellular)
                } footer: {
                    Text("When using cellular data, switch to Global Mode.")
                }
                
                Section {
                    if ssidDrafts.isEmpty && !isEditing {
                        Text("No trusted SSIDs")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach($ssidDrafts) { $draft in
                            if isEditing {
                                TextField("SSID", text: $draft.value)
                                    .autocorrectionDisabled()
                                    .textInputAutocapitalization(.never)
                            } else {
                                Text(draft.value)
                            }
                        }
                        .onDelete { offsets in
                            ssidDrafts.remove(atOffsets: offsets)
                            if !isEditing { save() }
                        }
                        .onMove { source, destination in
                            ssidDrafts.move(fromOffsets: source, toOffset: destination)
                            if !isEditing { save() }
                        }
                    }
                    
                    if !isEditing, let currentSSID, !trimmedSSIDs.contains(currentSSID) {
                        Button {
                            withAnimation {
                                ssidDrafts.append(TrustedSSIDDraft(value: currentSSID))
                            }
                            save()
                        } label: {
                            Label("Add SSID “\(currentSSID)”", systemImage: "wifi")
                        }
                    }
                } header: {
                    Text("Trusted SSIDs")
                } footer: {
                    Text("When connected to a trusted SSID, switch to the mode for trusted networks.")
                }
            }
            .navigationTitle("Trusted Network")
            .toolbar {
                ToolbarItem {
                    EditButton()
                }
            }
            .onAppear {
                loadInitial()
                refreshCurrentSSID()
            }
            .onChange(of: isEditing) { _, newValue in
                if newValue {
                    ensureTrailingBlankDraft()
                } else {
                    save()
                }
            }
            .onChange(of: ssidDrafts) {
                if isEditing {
                    ensureTrailingBlankDraft()
                }
            }
        }
    }

    private func loadInitial() {
        ssidDrafts = settings.trustedSSIDs.map { TrustedSSIDDraft(value: $0) }
    }
    
    private func ensureTrailingBlankDraft() {
        if ssidDrafts.last?.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty != true {
            ssidDrafts.append(TrustedSSIDDraft(value: ""))
        }
    }
    
    private func save() {
        var seen = Set<String>()
        let reconciled = ssidDrafts.compactMap { draft -> TrustedSSIDDraft? in
            let trimmed = draft.value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, seen.insert(trimmed).inserted else { return nil }
            var normalized = draft
            normalized.value = trimmed
            return normalized
        }
        ssidDrafts = reconciled
        settings.trustedSSIDs = reconciled.map(\.value)
    }
    
    private func refreshCurrentSSID() {
        NEHotspotNetwork.fetchCurrent { network in
            let ssid = network?.ssid
            Task { @MainActor in
                currentSSID = ssid
            }
        }
    }
}
