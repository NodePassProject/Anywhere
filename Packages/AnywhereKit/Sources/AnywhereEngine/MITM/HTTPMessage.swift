//
//  HTTPMessage.swift
//  Anywhere
//
//  Created by NodePassProject on 6/4/26.
//

import Foundation
import AnywhereCore

package nonisolated struct HTTPMessage {
    package let phase: MITMPhase
    package var method: String?
    package var url: String?
    package var originalURL: String?
    package var status: Int?
    package var headers: [(name: String, value: String)]
    package var body: Data
    package let ruleSetID: UUID?
}
