//
//  TunnelSessionReaction.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import NetworkExtension
import AnywhereCore

@MainActor
package struct TunnelSessionReaction {
    package let tunnel: TunnelController
    package let stats: ConnectionStats
    package let selection: ProxySelection

    package func run() {
        let status = tunnel.rawStatus
        if status == .connected {
            stats.startPolling { [weak tunnel] data in
                await tunnel?.sendRaw(data)
            }
        } else {
            stats.stopPolling()
            if status == .disconnected || status == .invalid {
                stats.reset()
                if tunnel.consumePendingReconnect(),
                   let configuration = selection.selectedConfiguration {
                    tunnel.connect(using: configuration)
                }
            }
        }
    }
}
