//
//  GatewayDeviceSettings.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation

package nonisolated struct GatewayDeviceSettings: Hashable, Sendable {
    package var address: String
    package var proxyMode: ProxyMode?
    package var mitmEnabled: Bool

    package init(address: String, proxyMode: ProxyMode? = nil, mitmEnabled: Bool = false) {
        self.address = address
        self.proxyMode = proxyMode
        self.mitmEnabled = mitmEnabled
    }

    package var isDefault: Bool {
        proxyMode == nil && !mitmEnabled
    }
}
