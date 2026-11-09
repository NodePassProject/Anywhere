//
//  VLESSEncryption0RTTCache.swift
//  Anywhere
//
//  Created by NodePassProject on 5/13/26.
//

import Foundation
import Synchronization

package nonisolated final class VLESSEncryption0RTTCache: Sendable {
    package nonisolated static let shared = VLESSEncryption0RTTCache()

    package struct Entry {
        package let pfsKey: Data
        package let ticket: Data
        package let expire: CFAbsoluteTime

        package init(pfsKey: Data, ticket: Data, expire: CFAbsoluteTime) {
            self.pfsKey = pfsKey
            self.ticket = ticket
            self.expire = expire
        }
    }

    private let entries = Mutex<[String: Entry]>([:])

    private init() {}

    package static func cacheKey(host: String, port: UInt16, config: VLESSEncryptionConfig) -> String {
        "\(host.lowercased()):\(port)|\(config.encoded())"
    }

    package func lookup(key: String) -> Entry? {
        entries.withLock { entries in
            guard let entry = entries[key] else { return nil }
            if entry.expire <= CFAbsoluteTimeGetCurrent() {
                entries.removeValue(forKey: key)
                return nil
            }
            return entry
        }
    }

    package func store(key: String, pfsKey: Data, ticket: Data, expire: CFAbsoluteTime) {
        entries.withLock { entries in
            entries[key] = Entry(pfsKey: pfsKey, ticket: ticket, expire: expire)
        }
    }

    package func invalidate(key: String, matching pfsKey: Data) {
        entries.withLock { entries in
            guard let entry = entries[key], entry.pfsKey == pfsKey else { return }
            entries.removeValue(forKey: key)
        }
    }

    package func clear() {
        entries.withLock { $0.removeAll(keepingCapacity: false) }
    }
}
