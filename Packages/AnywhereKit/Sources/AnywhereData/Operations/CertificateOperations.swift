//
//  CertificateOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct CertificateOperations {
    package let store: CertificateStore

    @discardableResult
    package func add(_ fingerprint: String) -> Bool {
        store.add(fingerprint)
    }

    package func replaceAll(with entries: [String]) {
        store.replaceAll(with: entries)
    }

    package func remove(_ fingerprint: String) {
        store.remove(fingerprint)
    }

    package func remove(atOffsets offsets: IndexSet) {
        store.remove(atOffsets: offsets)
    }
}
