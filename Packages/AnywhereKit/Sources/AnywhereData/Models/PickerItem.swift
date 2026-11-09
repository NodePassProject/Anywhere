//
//  PickerItem.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import AnywhereCore

package nonisolated struct PickerItem: Identifiable, Hashable {
    package let id: UUID
    package let name: String

    package init(id: UUID, name: String) {
        self.id = id
        self.name = name
    }
}
