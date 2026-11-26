//
//  TunnelAddress.swift
//  Anywhere
//
//  Created by NodePassProject on 9/26/26.
//

import Foundation

package nonisolated enum TunnelAddress {
    package static let ipv4 = "10.8.0.1"
    package static let subnetMask = "255.255.255.0"
    package static let reflection = "10.7.0.1"
    package static let gatewayDNS = "198.19.0.1"

    private static let mask = value(of: subnetMask) ?? .max
    private static let network = (value(of: ipv4) ?? 0) & mask

    package static func isOnLink(_ ip: String) -> Bool {
        guard let value = value(of: ip) else { return false }
        return value & mask == network
    }

    private static func value(of ip: String) -> UInt32? {
        var raw = in_addr()
        guard inet_pton(AF_INET, ip, &raw) == 1 else { return nil }
        return UInt32(bigEndian: raw.s_addr)
    }
}
