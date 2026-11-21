//
//  SettingsStore.swift
//  Anywhere
//
//  Created by NodePassProject on 11/9/26.
//

import Foundation

nonisolated private let logger = AnywhereLogger(category: "SettingsStore")

/// Key-value storage behind `AWCore`.
package protocol SettingsStore: Sendable {
    func object(forKey key: String) -> Any?
    func set(_ value: Any?, forKey key: String)
    func removeObject(forKey key: String)
    /// Applies every entry; `nil` removes the key.
    func merge(_ changes: [String: Any?])
    func register(defaults: [String: Any])
}

extension SettingsStore {
    package func merge(_ changes: [String: Any?]) {
        for (key, value) in changes {
            set(value, forKey: key)
        }
    }

    package func bool(forKey key: String) -> Bool {
        switch object(forKey: key) {
        case let value as Bool: value
        case let value as NSNumber: value.boolValue
        case let value as String: ["1", "true", "yes"].contains(value.lowercased())
        default: false
        }
    }

    package func string(forKey key: String) -> String? {
        switch object(forKey: key) {
        case let value as String: value
        case let value as NSNumber: value.stringValue
        default: nil
        }
    }

    package func stringArray(forKey key: String) -> [String]? {
        object(forKey: key) as? [String]
    }

    package func data(forKey key: String) -> Data? {
        object(forKey: key) as? Data
    }

    package func dictionary(forKey key: String) -> [String: Any]? {
        object(forKey: key) as? [String: Any]
    }
}

// MARK: - UserDefaults

/// The App Group's `UserDefaults` suite, shared by every process that can open it.
package struct UserDefaultsStore: SettingsStore {
    nonisolated(unsafe) private let defaults: UserDefaults

    package init(suiteName: String) {
        if let defaults = UserDefaults(suiteName: suiteName) {
            self.defaults = defaults
        } else {
            logger.error(.settings, "Suite \(suiteName) unavailable; using the standard defaults")
            defaults = .standard
        }
    }

    package func object(forKey key: String) -> Any? {
        defaults.object(forKey: key)
    }

    package func set(_ value: Any?, forKey key: String) {
        defaults.set(value, forKey: key)
    }

    package func removeObject(forKey key: String) {
        defaults.removeObject(forKey: key)
    }

    package func register(defaults registration: [String: Any]) {
        defaults.register(defaults: registration)
    }
}

// MARK: - Property List

/// A property list owned by this process, for processes without a shared suite.
package final class PropertyListStore: SettingsStore, @unchecked Sendable {
    private let url: URL
    private let lock = NSLock()
    private var values: [String: Any]
    private var registered: [String: Any] = [:]

    package init(url: URL) {
        self.url = url
        if let data = try? Data(contentsOf: url),
           let stored = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
            values = stored
        } else {
            values = [:]
        }
    }

    package func object(forKey key: String) -> Any? {
        lock.withLock { values[key] ?? registered[key] }
    }

    package func set(_ value: Any?, forKey key: String) {
        merge([key: value])
    }

    package func removeObject(forKey key: String) {
        merge([key: nil])
    }

    package func merge(_ changes: [String: Any?]) {
        lock.withLock {
            var changed = false
            for (key, value) in changes {
                if let value {
                    values[key] = value
                    changed = true
                } else if values.removeValue(forKey: key) != nil {
                    changed = true
                }
            }
            if changed {
                persist()
            }
        }
    }

    package func register(defaults registration: [String: Any]) {
        lock.withLock {
            registered.merge(registration) { _, new in new }
        }
    }

    private func persist() {
        do {
            let data = try PropertyListSerialization.data(fromPropertyList: values, format: .binary, options: 0)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
        } catch {
            logger.report(.settings, "Write failed", error: error)
        }
    }
}
