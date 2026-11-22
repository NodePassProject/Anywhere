//
//  SocketAddress.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation

package nonisolated struct SocketAddress: Sendable {
    package let storage: sockaddr_storage
    package let length: socklen_t

    package var family: Int32 { Int32(storage.ss_family) }
    package var isIPv4: Bool { family == AF_INET }

    package init?(_ storage: sockaddr_storage) {
        switch Int32(storage.ss_family) {
        case AF_INET: length = socklen_t(MemoryLayout<sockaddr_in>.size)
        case AF_INET6: length = socklen_t(MemoryLayout<sockaddr_in6>.size)
        default: return nil
        }
        self.storage = storage
    }

    package init?(ipLiteral: String, port: UInt16) {
        let bare = DNSName.stripBrackets(ipLiteral)
        var storage = sockaddr_storage()

        var address4 = in_addr()
        if inet_pton(AF_INET, bare, &address4) == 1 {
            withUnsafeMutablePointer(to: &storage) { pointer in
                pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    sin.pointee.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    sin.pointee.sin_family = sa_family_t(AF_INET)
                    sin.pointee.sin_port = port.bigEndian
                    sin.pointee.sin_addr = address4
                }
            }
            self.storage = storage
            length = socklen_t(MemoryLayout<sockaddr_in>.size)
            return
        }

        let parts = bare.split(separator: "%", maxSplits: 1)
        guard let host = parts.first else { return nil }
        var address6 = in6_addr()
        guard inet_pton(AF_INET6, String(host), &address6) == 1 else { return nil }
        let scope = parts.count == 2 ? if_nametoindex(String(parts[1])) : 0
        withUnsafeMutablePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                sin6.pointee.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                sin6.pointee.sin6_family = sa_family_t(AF_INET6)
                sin6.pointee.sin6_port = port.bigEndian
                sin6.pointee.sin6_addr = address6
                sin6.pointee.sin6_scope_id = scope
            }
        }
        self.storage = storage
        length = socklen_t(MemoryLayout<sockaddr_in6>.size)
    }

    package static func wildcard(family: Int32, port: UInt16 = 0) -> SocketAddress? {
        var storage = sockaddr_storage()
        storage.ss_family = sa_family_t(family)
        storage.ss_len = family == AF_INET
            ? UInt8(MemoryLayout<sockaddr_in>.size)
            : UInt8(MemoryLayout<sockaddr_in6>.size)
        withUnsafeMutablePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_port = port.bigEndian }
        }
        return SocketAddress(storage)
    }

    package var port: UInt16 {
        withUnsafePointer(to: storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin_port) }
        }
    }
}

// MARK: - Sockets

nonisolated extension SocketAddress {
    private static let unroutableCodes: Set<Int32> = [ENETUNREACH, EHOSTUNREACH, ENETDOWN, EHOSTDOWN, EADDRNOTAVAIL]

    package func makeSocket(type: Int32) -> Int32 {
        let descriptor = socket(family, type, 0)
        guard descriptor >= 0 else { return -1 }
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        Self.setOption(descriptor, SOL_SOCKET, SO_NOSIGPIPE, 1)
        return descriptor
    }

    package func connect(_ descriptor: Int32) -> Int32 {
        var storage = storage
        let status = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(descriptor, $0, length) }
        }
        return status == 0 ? 0 : errno
    }

    package func bind(_ descriptor: Int32) -> Int32 {
        var storage = storage
        let status = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(descriptor, $0, length) }
        }
        return status == 0 ? 0 : errno
    }

    package static func local(of descriptor: Int32) -> SocketAddress? {
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let status = withUnsafeMutablePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        return status == 0 ? SocketAddress(storage) : nil
    }

    package static func setOption(_ descriptor: Int32, _ level: Int32, _ name: Int32, _ value: Int32) {
        var value = value
        _ = setsockopt(descriptor, level, name, &value, socklen_t(MemoryLayout<Int32>.size))
    }

    package static func option(_ descriptor: Int32, _ level: Int32, _ name: Int32) -> Int32 {
        var value: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, level, name, &value, &length) == 0 else { return 0 }
        return value
    }

    package static func smoothedRoundTripNanoseconds(of descriptor: Int32) -> UInt64 {
        var info = tcp_connection_info()
        var length = socklen_t(MemoryLayout<tcp_connection_info>.size)
        guard getsockopt(descriptor, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &length) == 0 else { return 0 }
        return UInt64(info.tcpi_srtt) * 1_000_000
    }

    package static func isUnroutable(_ code: Int32) -> Bool {
        unroutableCodes.contains(code)
    }

    private var isRoutable: Bool {
        let descriptor = socket(family, SOCK_DGRAM, 0)
        guard descriptor >= 0 else { return true }
        defer { close(descriptor) }
        return !Self.isUnroutable(connect(descriptor))
    }
}

// MARK: - Dialing

nonisolated extension SocketAddress {
    private static let maxDialCandidates = 4

    package static func dialCandidates(
        host: String,
        port: UInt16,
        resolution: DialResolution
    ) async throws -> [SocketAddress] {
        let resolver = resolution.resolver
        let literal = SocketAddress(ipLiteral: host, port: port)
        let addresses = literal == nil ? await resolver.resolveAll(host) : []
        let primary = literal.map { [$0] } ?? candidates(from: addresses, port: port)

        if let first = primary.first, first.isIPv4, !first.isRoutable {
            var fallback: [String] = []
            if literal == nil {
                fallback = await resolver.resolveAll(host, family: .ipv6)
            }
            if fallback.isEmpty {
                fallback = await resolver.translatedAddresses(for: literal == nil ? addresses[0] : host)
            }
            let translated = candidates(from: fallback, port: port)
            if !translated.isEmpty { return translated }
        }

        guard !primary.isEmpty else {
            throw AnywhereError.dns(.noAddresses(host: host))
        }
        return primary
    }

    private static func candidates(from addresses: [String], port: UInt16) -> [SocketAddress] {
        addresses.prefix(maxDialCandidates).compactMap { SocketAddress(ipLiteral: $0, port: port) }
    }
}

// MARK: - Dial resolution

package nonisolated enum DialResolution: Sendable {
    case system
    case proxies
    case localRequests

    package var resolver: DNSResolver {
        switch self {
        case .system: .system
        case .proxies: .proxies
        case .localRequests: .localRequests
        }
    }
}
