//
//  NetworkContext.swift
//  Anywhere
//
//  Created by NodePassProject on 7/13/26.
//

import Foundation
import AnywhereCore

package nonisolated struct NetworkContext: Equatable {
    package var isWiFi = false
    package var isCellular = false
    package var ssid: String?
    package var isBehindGateway = false
}
