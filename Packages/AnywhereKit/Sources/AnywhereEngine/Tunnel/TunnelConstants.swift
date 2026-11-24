//
//  TunnelConstants.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import AnywhereCore

package nonisolated enum TunnelConstants {

    // MARK: - Connection Timeouts
    
    package static let connectionIdleTimeout: TimeInterval = 7440
    package static let drainBeforeCloseTimeout: TimeInterval = 5
    package static let handshakeTimeout: TimeInterval = 10
    package static let sniffDeadline: TimeInterval = 0.5
    package static let pressureIdleTimeout: TimeInterval = 10

    // MARK: - Host Wi-Fi

    package static let hostWiFiQueryTimeout: Duration = .seconds(1)

    // MARK: - Gateway Detection

    package static let gatewayBeaconTimeout: Duration = .seconds(1)
    package static let gatewayBeaconRetryDelay: Duration = .milliseconds(300)
    package static let gatewayBeaconAnswerTTL: UInt32 = 0

    // MARK: - Tunnel MTU

    package static let tunnelMTUCandidates = [4064, 4032, 3072, 2016]
    package static let fallbackMTU = 1500

    // MARK: - Inbound Queue

    package static let inboundQueueLimit = 2 * 1024 * 1024

    // MARK: - Output Writes

    package static let outputWriteLimit = 64
    package static let outputRetryLimit = 8
    package static let outputRetryDelayMicroseconds = 50

    // MARK: - TCP Buffer Sizes
    
    #if os(macOS)
    package static let tcpGlobalBufferBudget = 128 * 1024 * 1024
    package static let tcpBufferGrowthBudget = 256 * 1024 * 1024
    #else
    package static let tcpGlobalBufferBudget = 16 * 1024 * 1024
    package static let tcpBufferGrowthBudget = 6 * 1024 * 1024
    #endif
    package static let tcpWindowSize = 64 * 1460
    package static let tcpMaximumWindow = 768 * 1024
    package static let tcpMaximumSendBuffer = 512 * 1024
    package static let tcpAcknowledgmentDelay: Duration = .milliseconds(5)

    // MARK: - UDP Settings

    #if os(macOS)
    package static let udpGlobalBufferBudget = 128 * 1024 * 1024
    #else
    package static let udpGlobalBufferBudget = 16 * 1024 * 1024
    #endif
    package static let udpPendingResolutionMaxBytes = 32 * 1024
    package static let udpIdleTimeoutUnreplied: TimeInterval = 30
    package static let udpIdleTimeoutStream: TimeInterval = 120
    package static let udpQUICBlockIdleTimeout: TimeInterval = 30
    package static let udpStreamMinReplies = 4
    package static let udpIntakeBacklog = 256

    // MARK: - Log Buffer

    package static let logRetentionInterval: CFAbsoluteTime = 300
    #if os(macOS)
    package static let logMaxEntries = 200
    #else
    package static let logMaxEntries = 50
    #endif
    package static let recentTunnelInterruptionWindow: CFAbsoluteTime = 8

    // MARK: - Request Log
    
    #if os(macOS)
    package static let requestLogMaxEntries = 500
    #else
    package static let requestLogMaxEntries = 200
    #endif

    // MARK: - Remote Devices

    package static let remoteDeviceRetentionInterval: CFAbsoluteTime = 300
    package static let remoteDeviceCapacity = 256

    // MARK: - Timer Intervals

    package static let udpCleanupCoalescingSec = 1

    // MARK: - Stack Lifecycle
    
    package static let restartThrottleInterval: CFAbsoluteTime = 2.0

    // MARK: - TLS Sniffer
    
    package static let tlsSnifferBufferLimit = 8192

    // MARK: - HTTP Sniffer
    
    package static let httpSnifferBufferLimit = 64 * 1024

    // MARK: - QUIC Sniffer

    package static let quicSnifferBufferLimit = 8192
    package static let quicSnifferDatagramLimit = 4
    package static let udpPendingSniffMaxBytes = 8 * 1024

    // MARK: - QUIC Fallback

    package static let quicFallbackGrace: TimeInterval = 0.5
    package static let quicFallbackWindow: TimeInterval = 3

    // MARK: - Synthetic Address Pool
    
    package static let syntheticAddressPoolBaseIPv4: UInt32 = 0xC612_0000
    package static let syntheticAddressPoolSize = 16_384

    // MARK: - Synthesized DNS answers
    
    package static let dnsSyntheticAddressAnswerTTL: UInt32 = 300
    package static let dnsBlockedAnswerTTL: UInt32 = 10
    package static let dnsHostMappingAnswerTTL: UInt32 = 300
}
