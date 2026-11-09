//
//  ProxyGroup.swift
//  Anywhere
//
//  Created by NodePassProject on 8/8/26.
//

import Foundation
import AnywhereCore

package nonisolated struct ProxyGroup: Identifiable, Codable, Hashable, SoftDeletable {
    package enum Kind: String, Codable {
        case servers, chains
    }

    package let id: UUID
    package var name: String
    package var kind: Kind
    package var memberIds: [UUID]
    package var updatedAt: Date
    package var deletedAt: Date? = nil

    package init(id: UUID = UUID(), name: String, kind: Kind, memberIds: [UUID] = [], updatedAt: Date = .now) {
        self.id = id
        self.name = name
        self.kind = kind
        self.memberIds = memberIds
        self.updatedAt = updatedAt
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        kind = try container.decode(Kind.self, forKey: .kind)
        memberIds = try container.decodeIfPresent([UUID].self, forKey: .memberIds) ?? []
        deletedAt = try container.decodeIfPresent(Date.self, forKey: .deletedAt)
        updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? deletedAt ?? .distantPast
    }
}
