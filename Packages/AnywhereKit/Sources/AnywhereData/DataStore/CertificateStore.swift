//
//  CertificateStore.swift
//  Anywhere
//
//  Created by NodePassProject on 3/10/26.
//

import Foundation
import Observation
import SwiftUI
import AnywhereCore

@MainActor
@Observable
package final class CertificateStore {
    package private(set) var fingerprints: [String] = []

    package init() {
        fingerprints = AWCore.getTrustedCertificateFingerprints()
    }

    @discardableResult
    package func add(_ fingerprint: String) -> Bool {
        let normalized = Self.normalize(fingerprint)
        guard Self.isValid(normalized), !fingerprints.contains(normalized) else { return false }
        fingerprints.append(normalized)
        save()
        return true
    }

    package func replaceAll(with entries: [String]) {
        var seen = Set<String>()
        var result: [String] = []
        for entry in entries {
            let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = Self.normalize(trimmed)
            let value = Self.isValid(normalized) ? normalized : trimmed
            guard !value.isEmpty, seen.insert(value).inserted else { continue }
            result.append(value)
        }
        guard result != fingerprints else { return }
        fingerprints = result
        save()
    }

    package func remove(_ fingerprint: String) {
        let normalized = Self.normalize(fingerprint)
        fingerprints.removeAll { $0 == normalized }
        save()
    }

    package func remove(atOffsets offsets: IndexSet) {
        fingerprints.remove(atOffsets: offsets)
        save()
    }

    // MARK: - Private

    private func save() {
        AWCore.setTrustedCertificateFingerprints(fingerprints)
        AWNotificationCenter.post(.certificatePolicy)
    }

    private static func isValid(_ normalized: String) -> Bool {
        normalized.count == 64 && normalized.allSatisfy(\.isHexDigit)
    }

    private static func normalize(_ fingerprint: String) -> String {
        fingerprint
            .replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: " ", with: "")
            .lowercased()
    }
}
