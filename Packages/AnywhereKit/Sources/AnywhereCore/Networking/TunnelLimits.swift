//
//  TunnelLimits.swift
//  Anywhere
//
//  Created by NodePassProject on 7/5/26.
//

import Foundation

package nonisolated enum TunnelLimits {
    package static let tcpMaxConnections = 128
    package static let udpMaxFlows = 128
    package static let udpMaxPendingResolutions = 64
    package static let udpMaxPendingSniffs = 64
    package static let udpMaxQUICBlocks = 256
}
