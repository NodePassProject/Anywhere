//
//  SourceClassifier.swift
//  Anywhere
//
//  Created by NodePassProject on 11/19/26.
//

import Foundation
import Synchronization
import AnywhereIP
import AnywhereCore

package nonisolated final class SourceClassifier: Sendable {
    private static let capacity = 4096

    private static let tunnelAddress: IPAddress = {
        var raw = in_addr()
        inet_pton(AF_INET, TunnelAddress.ipv4, &raw)
        return .v4(IPAddress.V4(rawValue: UInt32(bigEndian: raw.s_addr)))
    }()

    private struct Interfaces {
        var addresses: Set<UInt32> = []
        var subnets: [(network: UInt32, mask: UInt32)] = []

        func locality(of address: UInt32) -> SourceLocality {
            if addresses.contains(address) { return .local }
            return subnets.contains { address & $0.mask == $0.network } ? .neighbor : .foreign
        }
    }

    private let verdicts = Mutex<[IPAddress: SourceLocality]>([:])

    package init() {}

    package func locality(of address: IPAddress) -> SourceLocality {
        guard case .v4(let v4) = address, address != Self.tunnelAddress else { return .local }
        return verdicts.withLock { verdicts in
            if let known = verdicts[address] { return known }
            let interfaces = Self.interfaces()
            guard !interfaces.addresses.isEmpty else { return .local }
            if verdicts.count >= Self.capacity { verdicts.removeAll(keepingCapacity: true) }
            let locality = interfaces.locality(of: v4.rawValue)
            verdicts[address] = locality
            return locality
        }
    }

    package func isRemote(_ address: IPAddress) -> Bool {
        locality(of: address) != .local
    }

    package func invalidate() {
        verdicts.withLock { $0.removeAll(keepingCapacity: true) }
    }

    private static func interfaces() -> Interfaces {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return Interfaces() }
        defer { freeifaddrs(first) }
        var interfaces = Interfaces()
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let address = ipv4(entry.pointee.ifa_addr) else { continue }
            interfaces.addresses.insert(address)
            let flags = Int32(entry.pointee.ifa_flags)
            guard flags & IFF_BROADCAST != 0, flags & (IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
                  let mask = ipv4(entry.pointee.ifa_netmask), mask != 0, mask != .max else { continue }
            interfaces.subnets.append((address & mask, mask))
        }
        return interfaces
    }

    private static func ipv4(_ address: UnsafeMutablePointer<sockaddr>?) -> UInt32? {
        guard let address, address.pointee.sa_family == sa_family_t(AF_INET) else { return nil }
        return UInt32(bigEndian: address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr })
    }
}
