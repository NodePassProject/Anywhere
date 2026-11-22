//
//  SSIDProxyMode.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation

package nonisolated struct SSIDProxyMode: Hashable, Sendable {
    package var ssid: String
    package var proxyMode: ProxyMode

    package init(ssid: String, proxyMode: ProxyMode) {
        self.ssid = ssid
        self.proxyMode = proxyMode
    }
}
