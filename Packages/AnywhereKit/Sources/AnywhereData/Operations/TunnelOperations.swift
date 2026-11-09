//
//  TunnelOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import NetworkExtension
import AnywhereCore

@MainActor
package struct TunnelOperations {
    package let tunnel: TunnelController
    package let selection: ProxySelection

    package func toggle() {
        switch tunnel.rawStatus {
        case .connected, .connecting:
            tunnel.disconnect()
        case .disconnected, .invalid:
            connect()
        default:
            break
        }
    }

    package func connect() {
        guard let configuration = selection.selectedConfiguration else { return }
        tunnel.connect(using: configuration)
    }

    package func disconnect() {
        tunnel.disconnect()
    }

    package func reconnect() {
        tunnel.reconnect()
    }
}
