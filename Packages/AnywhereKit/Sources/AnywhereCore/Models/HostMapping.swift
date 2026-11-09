//
//  HostMapping.swift
//  Anywhere
//
//  Created by NodePassProject on 10/10/26.
//

import Foundation

package nonisolated struct HostMapping: Codable, Hashable, Sendable {
    package var host: String
    package var address: String

    package init(host: String, address: String) {
        self.host = host
        self.address = address
    }

    package var isValid: Bool {
        DNSName.normalizedHost(host) != nil && Self.canonicalAddress(address) != nil
    }

    package static func canonicalAddress(_ address: String) -> String? {
        let bare = DNSName.stripBrackets(address.trimmingCharacters(in: .whitespacesAndNewlines))
        return DNSUpstream.canonicalIPv4(bare) ?? DNSUpstream.canonicalIPv6(bare)
    }

    package static func load() -> [HostMapping] {
        guard let data = AWCore.getHostMappingsData() else { return [] }
        return (try? JSONDecoder().decode([HostMapping].self, from: data)) ?? []
    }

    package static func store(_ mappings: [HostMapping]) {
        guard !mappings.isEmpty else { return AWCore.setHostMappingsData(nil) }
        AWCore.setHostMappingsData(try? JSONEncoder().encode(mappings))
    }
}
