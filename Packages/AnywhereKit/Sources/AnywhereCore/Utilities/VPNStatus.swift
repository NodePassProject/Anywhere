//
//  VPNStatus.swift
//  Anywhere
//
//  Created by NodePassProject on 7/4/26.
//

import Foundation

package nonisolated enum VPNStatus: Int, Codable {
    case invalid
    case disconnected
    case connecting
    case connected
    case reasserting
    case disconnecting

    package var isTransitioning: Bool {
        self == .connecting || self == .disconnecting || self == .reasserting
    }
    
    package var localizedText: String {
        switch self {
        case .connected:
            return String(localized: "Connected", bundle: .module)
        case .connecting:
            return String(localized: "Connecting", bundle: .module)
        case .disconnecting:
            return String(localized: "Disconnecting", bundle: .module)
        case .reasserting:
            return String(localized: "Reconnecting", bundle: .module)
        case .disconnected:
            return String(localized: "Disconnected", bundle: .module)
        case .invalid:
            return String(localized: "Not Configured", bundle: .module)
        }
    }
}
