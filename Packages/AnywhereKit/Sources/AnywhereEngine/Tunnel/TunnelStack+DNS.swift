//
//  TunnelStack+DNS.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import AnywhereCore

extension TunnelStack {

    // MARK: - DNS Interception (Synthetic Address)

    package enum DNSDestination {
        case anywhereResolver
        case publicResolver
    }
    
    package static let interceptedDNSServers: [String: DNSDestination] = [
        TunnelAddress.ipv4: .anywhereResolver,
        TunnelAddress.gatewayDNS: .anywhereResolver,
        "8.8.8.8": .publicResolver,
        "8.8.4.4": .publicResolver,
        "2001:4860:4860::8888": .publicResolver,
        "2001:4860:4860::8844": .publicResolver,
    ]
    
    package static func interceptExemptDNSServers() -> Set<String> {
        let upstreams = [
            AWCore.getSubscriptionDNSUpstream(),
            AWCore.getProxyDNSUpstream(),
            AWCore.getECHDNSUpstream(),
            AWCore.getLocalRequestDNSUpstream(),
            AWCore.getFallbackDNSUpstream()
        ]
        var addresses: Set<String> = []
        for case .udp(let host, _) in upstreams
        where interceptedDNSServers[host] == .publicResolver {
            addresses.insert(host)
        }
        return addresses
    }
    
    package static func dnsDestination(for dstIP: String, exempting exempt: Set<String>) -> DNSDestination? {
        switch interceptedDNSServers[dstIP] {
        case .anywhereResolver:
            return .anywhereResolver
        case .publicResolver:
            return exempt.contains(dstIP) ? nil : .publicResolver
        case nil:
            return nil
        }
    }
}
