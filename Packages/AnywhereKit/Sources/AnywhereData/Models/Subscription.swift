//
//  Subscription.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import AnywhereCore

package nonisolated struct Subscription: Identifiable, Codable, SoftDeletable {
    package let id: UUID
    package var name: String
    package var url: String
    package var lastUpdate: Date?
    package var upload: Int64?
    package var download: Int64?
    package var total: Int64?
    package var expire: Date?
    package var iconLight: Data?
    package var iconDark: Data?
    package var isNameCustomized: Bool
    package var updatedAt: Date
    package var deletedAt: Date? = nil

    package init(id: UUID = UUID(), name: String, url: String, lastUpdate: Date? = nil, upload: Int64? = nil, download: Int64? = nil, total: Int64? = nil, expire: Date? = nil, iconLight: Data? = nil, iconDark: Data? = nil, isNameCustomized: Bool = false, updatedAt: Date = .now) {
        self.id = id
        self.name = name
        self.url = url
        self.lastUpdate = lastUpdate
        self.upload = upload
        self.download = download
        self.total = total
        self.expire = expire
        self.iconLight = iconLight
        self.iconDark = iconDark
        self.isNameCustomized = isNameCustomized
        self.updatedAt = updatedAt
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        url = try container.decode(String.self, forKey: .url)
        lastUpdate = try container.decodeIfPresent(Date.self, forKey: .lastUpdate)
        upload = try container.decodeIfPresent(Int64.self, forKey: .upload)
        download = try container.decodeIfPresent(Int64.self, forKey: .download)
        total = try container.decodeIfPresent(Int64.self, forKey: .total)
        expire = try container.decodeIfPresent(Date.self, forKey: .expire)
        iconLight = try container.decodeIfPresent(Data.self, forKey: .iconLight)
        iconDark = try container.decodeIfPresent(Data.self, forKey: .iconDark)
        isNameCustomized = (try? container.decode(Bool.self, forKey: .isNameCustomized)) ?? false
        deletedAt = try container.decodeIfPresent(Date.self, forKey: .deletedAt)
        updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? deletedAt ?? .distantPast
    }
}
