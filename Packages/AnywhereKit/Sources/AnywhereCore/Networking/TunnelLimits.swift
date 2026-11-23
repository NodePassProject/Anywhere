//
//  TunnelLimits.swift
//  Anywhere
//
//  Created by NodePassProject on 7/5/26.
//

import Foundation

package nonisolated enum TunnelLimits {
    #if os(macOS)
    package static let tcpMaxConnections = 1024
    package static let udpMaxFlows = 1024
    package static let udpMaxPendingResolutions = 256
    package static let udpMaxPendingSniffs = 256
    package static let udpMaxQUICBlocks = 1024
    package static let udpMaxQUICVerdicts = 1024
    package static let memoryLimit: UInt64 = 1024 * 1024 * 1024
    #else
    package static let tcpMaxConnections = 128
    package static let udpMaxFlows = 128
    package static let udpMaxPendingResolutions = 64
    package static let udpMaxPendingSniffs = 64
    package static let udpMaxQUICBlocks = 256
    package static let udpMaxQUICVerdicts = 256
    package static let memoryLimit: UInt64 = 50 * 1024 * 1024
    #endif
}
