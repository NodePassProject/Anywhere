//
//  ScenesView.swift
//  Anywhere
//
//  Created by NodePassProject on 6/23/26.
//

import SwiftUI
import NetworkExtension
import AnywhereCore
import AnywhereData

private struct SSIDProxyModeDraft: Identifiable, Equatable {
    let id = UUID()
    var ssid: String
    var proxyMode: ProxyMode
}

struct ScenesView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.editMode) private var editMode
    @Environment(AppSettings.self) private var settings

    var showsCloseButton = false

    @State private var ssidDrafts: [SSIDProxyModeDraft] = []
    @State private var currentSSID: String?

    private var isEditing: Bool { editMode?.wrappedValue.isEditing == true }

    private var trimmedSSIDs: [String] {
        ssidDrafts
            .map { $0.ssid.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    var body: some View {
        NavigationStack {
            @Bindable var settings = settings
            Form {
                Section {
                    Picker(selection: $settings.proxyMode) {
                        ForEach(ProxyMode.allCases, id: \.self) { mode in
                            Label(mode.title, systemImage: mode.symbol).tag(mode)
                        }
                    } label: {
                        TextWithColorfulIcon(title: "Mode", systemName: "gearshape.2.fill", foregroundStyle: .white, backgroundStyle: .purple.gradient)
                    }
                } footer: {
                    if let summary = settings.proxyMode.summary {
                        Text(summary)
                    }
                }

                Section {
                    Picker("Cellular Data", selection: $settings.cellularProxyMode) {
                        Text("Default").tag(ProxyMode?.none)
                        ForEach(ProxyMode.allCases, id: \.self) { mode in
                            Label(mode.title, systemImage: mode.symbol).tag(ProxyMode?.some(mode))
                        }
                    }
                } footer: {
                    Text("The mode Anywhere switches to when using cellular data.")
                }

                Section {
                    if ssidDrafts.isEmpty && !isEditing {
                        Text("No SSIDs")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach($ssidDrafts) { $draft in
                            if isEditing {
                                TextField("SSID", text: $draft.ssid)
                                    .autocorrectionDisabled()
                                    .textInputAutocapitalization(.never)
                            } else {
                                Picker(draft.ssid, selection: $draft.proxyMode) {
                                    ForEach(ProxyMode.allCases, id: \.self) { mode in
                                        Label(mode.title, systemImage: mode.symbol).tag(mode)
                                    }
                                }
                            }
                        }
                        .onDelete { offsets in
                            ssidDrafts.remove(atOffsets: offsets)
                        }
                        .onMove { source, destination in
                            ssidDrafts.move(fromOffsets: source, toOffset: destination)
                        }
                    }

                    if !isEditing, let currentSSID, !trimmedSSIDs.contains(currentSSID) {
                        Button {
                            withAnimation {
                                ssidDrafts.append(SSIDProxyModeDraft(ssid: currentSSID, proxyMode: .direct))
                            }
                        } label: {
                            Label("Add SSID “\(currentSSID)”", systemImage: "wifi")
                        }
                    }
                } header: {
                    Text("Wi-Fi")
                } footer: {
                    Text("The mode Anywhere switches to when connected to each SSID.")
                }

                Section {
                    Toggle("Anywhere Gateway Detection", isOn: $settings.gatewayDetectionEnabled)
                } header: {
                    Text("Gateway")
                } footer: {
                    Text("Switches to \(ProxyMode.strictDirect.title) when this device is connected to Anywhere Gateway.")
                }
            }
            .navigationTitle("Scenes")
            .toolbar {
                if showsCloseButton {
                    ToolbarItem(placement: .cancellationAction) {
                        Button {
                            dismiss()
                        } label: {
                            Label("Close", systemImage: "xmark")
                        }
                    }
                }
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
                } else {
                    save()
                }
            }
        }
    }

    private func loadInitial() {
        ssidDrafts = settings.ssidProxyModes.map { SSIDProxyModeDraft(ssid: $0.ssid, proxyMode: $0.proxyMode) }
    }

    private func ensureTrailingBlankDraft() {
        if ssidDrafts.last?.ssid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty != true {
            ssidDrafts.append(SSIDProxyModeDraft(ssid: "", proxyMode: .direct))
        }
    }

    private func save() {
        var seen = Set<String>()
        let reconciled = ssidDrafts.compactMap { draft -> SSIDProxyModeDraft? in
            let trimmed = draft.ssid.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, seen.insert(trimmed).inserted else { return nil }
            var normalized = draft
            normalized.ssid = trimmed
            return normalized
        }
        if ssidDrafts != reconciled {
            ssidDrafts = reconciled
        }
        let ssidProxyModes = reconciled.map { SSIDProxyMode(ssid: $0.ssid, proxyMode: $0.proxyMode) }
        if settings.ssidProxyModes != ssidProxyModes {
            settings.ssidProxyModes = ssidProxyModes
        }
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
