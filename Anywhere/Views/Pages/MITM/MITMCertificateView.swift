//
//  MITMCertificateView.swift
//  Anywhere
//
//  Created by NodePassProject on 5/3/26.
//

import SwiftUI
import Observation
import UIKit
import UniformTypeIdentifiers
import AnywhereCore
import AnywhereData

@MainActor
@Observable
final class MITMCertificateController {

    @ObservationIgnored private let store = MITMCertificateStore()

    private(set) var hasCA: Bool = false
    private(set) var isTrusted: Bool = false
    private(set) var name: String?

    init() {
        (hasCA, isTrusted) = currentState()
        name = store.certificateName()
    }

    func refresh() {
        let (exists, trustedNow) = currentState()
        name = store.certificateName()
        guard exists != hasCA || trustedNow != isTrusted else { return }
        hasCA = exists
        isTrusted = trustedNow
        AWNotificationCenter.post(.mitm)
    }

    func ensureCA() throws {
        _ = try store.loadOrCreateCA()
        refresh()
    }

    func regenerate() throws {
        _ = try store.regenerate()
        refresh()
    }

    func importCertificate(_ data: Data, password: String) throws {
        _ = try store.importCA(pkcs12: data, password: password)
        (hasCA, isTrusted) = currentState()
        name = store.certificateName()
        AWNotificationCenter.post(.mitm)
    }

    func delete() {
        store.delete()
        refresh()
    }

    func certificateData() -> Data? {
        store.exportCertificateDER()
    }

    func mobileConfigData() -> Data? {
        store.exportMobileConfig()
    }

    private func currentState() -> (hasCA: Bool, isTrusted: Bool) {
        let exists = store.exportCertificateDER() != nil
        return (exists, exists && store.isCATrusted())
    }
}

struct MITMCertificateView: View {
    @Environment(\.scenePhase) private var scenePhase

    @Environment(MITMCertificateController.self) private var controller

    private static let defaultName = "Anywhere Root Certificate"

    @State private var isExportingCertificate = false
    @State private var isImporting = false
    @State private var pendingImport: Data?
    @State private var importPassword = ""
    @State private var showImportPassword = false
    @State private var showRegenerateConfirm = false
    @State private var showDeleteConfirm = false
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Section {
                HStack {
                    Image("certificate")
                        .resizable()
                        .scaledToFit()
                        .frame(width: 60)
                    VStack(alignment: .leading) {
                        HStack {
                            Image(systemName: badgeIcon)
                                .foregroundStyle(badgeColor)
                                .animation(.default, value: badgeIcon)
                                .animation(.default, value: badgeColor)
                            Text(badgeTitle)
                                .font(.headline)
                                .animation(.default, value: badgeTitle)
                        }
                        Text(badgeSubtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .animation(.default, value: badgeSubtitle)
                    }
                }
                .frame(minHeight: 80)
            }

            if controller.hasCA {
                Section {
                    Button {
                        installProfile()
                    } label: {
                        Label("Install Certificate", systemImage: "square.and.arrow.down")
                    }
                }

                Section {
                    Button {
                        prepareCerExport()
                    } label: {
                        Label("Export Certificate", systemImage: "square.and.arrow.up")
                    }

                    Button {
                        showRegenerateConfirm = true
                    } label: {
                        Label("Regenerate Certificate", systemImage: "arrow.clockwise")
                    }

                    Button(role: .destructive) {
                        showDeleteConfirm = true
                    } label: {
                        Label("Delete Certificate", systemImage: "trash")
                    }
                }
            } else {
                Section {
                    Button {
                        do {
                            try controller.ensureCA()
                        } catch {
                            errorMessage = String(describing: error)
                        }
                    } label: {
                        Label("Generate Certificate", systemImage: "plus")
                    }

                    Button {
                        isImporting = true
                    } label: {
                        Label("Import Certificate", systemImage: "square.and.arrow.down")
                    }
                }
            }
        }
        .navigationTitle("Root Certificate")
        .alert("Regenerate Certificate", isPresented: $showRegenerateConfirm) {
            Button("Regenerate", role: .destructive) {
                do {
                    try controller.regenerate()
                } catch {
                    errorMessage = String(describing: error)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Any previously installed MITM profile will stop working until you re-install the new certificate.")
        }
        .fileImporter(isPresented: $isImporting, allowedContentTypes: [.pkcs12]) { result in
            handleImportedFile(result)
        }
        .alert("Import Certificate", isPresented: $showImportPassword) {
            SecureField("Password", text: $importPassword)
            Button("Import") {
                importCertificate()
            }
            Button("Cancel", role: .cancel) {
                clearPendingImport()
            }
        } message: {
            Text("Enter the password for the certificate file.")
        }
        .alert("Delete Certificate", isPresented: $showDeleteConfirm) {
            Button("Delete", role: .destructive) {
                controller.delete()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("You'll need to regenerate a certificate to use MITM again.")
        }
        .alert("Error", isPresented: Binding(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
        .sheet(isPresented: $isExportingCertificate) {
            if let url = certificateURL() {
                ShareSheet(items: [url])
            }
        }
        .onAppear {
            controller.refresh()
        }
        .onDisappear {
            Task { await MITMProfileServer.shared.stop() }
        }
        .onChange(of: scenePhase) { _, newValue in
            if newValue == .active {
                controller.refresh()
            }
        }
    }

    // MARK: - Status badge

    private var badgeIcon: String {
        if !controller.hasCA { return "xmark.circle.fill" }
        return controller.isTrusted ? "checkmark.circle.fill" : "exclamationmark.circle.fill"
    }

    private var badgeColor: Color {
        if !controller.hasCA { return .red }
        return controller.isTrusted ? .green : .orange
    }

    private var badgeTitle: String {
        if !controller.hasCA { return String(localized: "No Certificate") }
        return controller.isTrusted ? String(localized: "Trusted") : String(localized: "Not Trusted")
    }

    private var badgeSubtitle: String {
        if !controller.hasCA {
            return String(localized: "Generate or import a certificate to begin.")
        }
        return controller.isTrusted
            ? String(localized: "\(controller.name ?? Self.defaultName) is installed and trusted.")
            : String(localized: "Install the profile and trust in Settings to use MITM.")
    }

    // MARK: - Import

    private func handleImportedFile(_ result: Result<URL, Error>) {
        do {
            let url = try result.get()
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }
            pendingImport = try Data(contentsOf: url)
            importPassword = ""
            showImportPassword = true
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func importCertificate() {
        defer { clearPendingImport() }
        guard let data = pendingImport else { return }
        do {
            try controller.importCertificate(data, password: importPassword)
        } catch AnywhereError.certificate(.incorrectPassword) {
            errorMessage = String(localized: "Incorrect password.")
        } catch AnywhereError.certificate(.importFailed) {
            errorMessage = String(localized: "Invalid certificate file.")
        } catch AnywhereError.certificate(.unusableAuthority(let detail)) {
            errorMessage = String(localized: "This certificate cannot be used as a root certificate.") + "\n" + detail
        } catch {
            errorMessage = String(describing: error)
        }
    }

    private func clearPendingImport() {
        pendingImport = nil
        importPassword = ""
    }

    // MARK: - Export

    private func prepareCerExport() {
        guard certificateURL() != nil else {
            errorMessage = String(localized: "Failed to export certificate.")
            return
        }
        isExportingCertificate = true
    }

    /// Profile install requires a URL; serve the .mobileconfig over a one-shot 127.0.0.1 HTTP server.
    private func installProfile() {
        guard let plist = controller.mobileConfigData() else {
            errorMessage = String(localized: "Failed to export profile.")
            return
        }
        Task { @MainActor in
            do {
                let url = try await MITMProfileServer.shared.start(payload: plist)
                UIApplication.shared.open(url) { success in
                    if !success {
                        Task { @MainActor in
                            errorMessage = String(localized: "Failed to open profile installer.")
                        }
                    }
                }
            } catch {
                errorMessage = String(describing: error)
            }
        }
    }

    private func certificateURL() -> URL? {
        guard let der = controller.certificateData() else { return nil }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("AnywhereMITMRoot.cer")
        do {
            try der.write(to: url, options: .atomic)
            return url
        } catch {
            errorMessage = String(describing: error)
            return nil
        }
    }
}

private struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
