//
//  UDPSourcePort.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation
import Synchronization

package nonisolated final class UDPSourcePort: Sendable {
    private let ports = Mutex([Int32: UInt16]())

    package init() {}

    package func bind(_ descriptor: Int32, family: Int32) -> Bool {
        SocketAddress.setOption(descriptor, SOL_SOCKET, SO_REUSEPORT, 1)
        if family == AF_INET6 { SocketAddress.setOption(descriptor, IPPROTO_IPV6, IPV6_V6ONLY, 1) }
        return ports.withLock { ports in
            if let port = ports[family], Self.bind(descriptor, family: family, port: port) != nil { return true }
            guard let port = Self.bind(descriptor, family: family, port: 0) else { return false }
            ports[family] = port
            return true
        }
    }

    private static func bind(_ descriptor: Int32, family: Int32, port: UInt16) -> UInt16? {
        guard let local = SocketAddress.wildcard(family: family, port: port), local.bind(descriptor) == 0,
              let bound = SocketAddress.local(of: descriptor)?.port, bound != 0 else { return nil }
        return bound
    }
}
