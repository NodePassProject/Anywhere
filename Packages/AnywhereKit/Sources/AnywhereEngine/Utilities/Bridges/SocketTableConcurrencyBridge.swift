//
//  SocketTableConcurrencyBridge.swift
//  Anywhere
//
//  Created by NodePassProject on 11/15/26.
//

#if os(macOS)
import Foundation
import Synchronization
import AnywhereIP
import AnywhereCore

package nonisolated final class SocketTableConcurrencyBridge: Sendable {
    package struct Owner: Sendable {
        package var process: TunnelRequestProcess?
        package var servesAnyDestination = false
    }

    private let queue = DispatchQueue(
        label: "com.argsment.Anywhere.SocketTableConcurrencyBridge",
        qos: .userInitiated
    )

    private let buffer = Mutex(SocketTable.Buffer())

    package init() {}

    deinit {
        buffer.withLock { $0.release() }
    }

    package func owners(of origins: [RequestOrigin]) async -> [Owner] {
        await withCheckedContinuation { continuation in
            queue.async { [self] in
                continuation.resume(returning: buffer.withLock { Self.ownersBlocking(of: origins, buffer: &$0) })
            }
        }
    }

    private static func ownersBlocking(of origins: [RequestOrigin], buffer: inout SocketTable.Buffer) -> [Owner] {
        var owners = [Owner](repeating: Owner(), count: origins.count)
        for transport in [RequestOrigin.Transport.tcp, .udp] {
            let indices = origins.indices.filter { origins[$0].transport == transport }
            guard !indices.isEmpty else { continue }
            let sockets = SocketTable.sockets(
                transport,
                localPorts: Set(indices.map { origins[$0].source.port }),
                buffer: &buffer
            )
            for index in indices {
                guard let socket = SocketTable.owner(of: origins[index], among: sockets) else { continue }
                owners[index] = Owner(process: process(owning: socket), servesAnyDestination: socket.remotePort == 0)
            }
        }
        return owners
    }

    private static func process(owning socket: SocketTable.Socket) -> TunnelRequestProcess? {
        let candidates = socket.effectivePID == socket.lastPID
            ? [socket.lastPID]
            : [socket.effectivePID, socket.lastPID]
        for pid in candidates where pid > 0 {
            if let path = executablePath(of: pid) {
                return TunnelRequestProcess(pid: pid, path: path)
            }
        }
        return nil
    }

    private static func executablePath(of pid: pid_t) -> String? {
        withUnsafeTemporaryAllocation(of: CChar.self, capacity: 4 * Int(MAXPATHLEN)) { buffer in
            guard proc_pidpath(pid, buffer.baseAddress, UInt32(buffer.count)) > 0 else { return nil }
            return String(cString: buffer.baseAddress!)
        }
    }
}

// MARK: - Socket table

private nonisolated enum SocketTable {
    struct Address: Equatable {
        var high: UInt64
        var low: UInt64

        init(_ pointer: UnsafeRawPointer) {
            high = UInt64(bigEndian: pointer.loadUnaligned(as: UInt64.self))
            low = UInt64(bigEndian: pointer.loadUnaligned(fromByteOffset: 8, as: UInt64.self))
        }

        var isUnspecified: Bool { high == 0 && low == 0 }

        func matches(_ address: IPAddress) -> Bool {
            switch address {
            case .v4(let v4): UInt32(truncatingIfNeeded: low) == v4.rawValue
            case .v6(let v6): high == v6.high && low == v6.low
            }
        }
    }

    struct Socket {
        var versions: UInt8
        var localPort: UInt16
        var remotePort: UInt16
        var local: Address
        var remote: Address
        var lastPID: pid_t = 0
        var effectivePID: pid_t = 0
    }

    struct Buffer {
        private var storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)

        mutating func reserve(_ count: Int) -> UnsafeMutableRawBufferPointer {
            if storage.count < count {
                storage.deallocate()
                storage = .allocate(byteCount: 2 * count, alignment: 8)
            }
            return storage
        }

        mutating func release() {
            storage.deallocate()
            storage = UnsafeMutableRawBufferPointer(start: nil, count: 0)
        }
    }

    private enum Kind {
        static let socket: UInt32 = 0x001
        static let inpcb: UInt32 = 0x010
    }

    private enum INPCB {
        static let remotePort = 16
        static let localPort = 18
        static let versions = 44
        static let remoteAddress = 48
        static let localAddress = 64
        static let minimumLength = 80
        static let ipv4: UInt8 = 0x1
        static let ipv6: UInt8 = 0x2
    }

    private enum XSocket {
        static let lastPID = 68
        static let effectivePID = 72
        static let minimumLength = 76
    }

    static func sockets(
        _ transport: RequestOrigin.Transport,
        localPorts: Set<UInt16>,
        buffer: inout Buffer
    ) -> [Socket] {
        let name = switch transport {
        case .tcp: "net.inet.tcp.pcblist_n"
        case .udp: "net.inet.udp.pcblist_n"
        }
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0 else { return [] }
        for _ in 0..<3 {
            size += size / 8 + 4096
            let table = buffer.reserve(size)
            var length = size
            if sysctlbyname(name, table.baseAddress, &length, nil, 0) == 0 {
                return parse(UnsafeRawBufferPointer(rebasing: table[..<min(length, size)]), localPorts: localPorts)
            }
            guard errno == ENOMEM else { return [] }
        }
        return []
    }

    private static func parse(_ table: UnsafeRawBufferPointer, localPorts: Set<UInt16>) -> [Socket] {
        guard table.count >= 8 else { return [] }
        let headerLength = Int(table.loadUnaligned(as: UInt32.self))
        guard headerLength >= 8 else { return [] }

        var sockets: [Socket] = []
        var current: Socket?
        var offset = headerLength
        while table.count - offset > headerLength {
            let length = Int(table.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            let kind = table.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self)
            guard length >= 8, offset + length <= table.count else { break }
            let item = table.baseAddress! + offset
            switch kind {
            case Kind.inpcb:
                current = nil
                guard length >= INPCB.minimumLength else { break }
                let localPort = UInt16(bigEndian: item.loadUnaligned(fromByteOffset: INPCB.localPort, as: UInt16.self))
                guard localPorts.contains(localPort) else { break }
                current = Socket(
                    versions: item.load(fromByteOffset: INPCB.versions, as: UInt8.self),
                    localPort: localPort,
                    remotePort: UInt16(bigEndian: item.loadUnaligned(fromByteOffset: INPCB.remotePort, as: UInt16.self)),
                    local: Address(item + INPCB.localAddress),
                    remote: Address(item + INPCB.remoteAddress)
                )
            case Kind.socket:
                guard var socket = current, length >= XSocket.minimumLength else { break }
                socket.lastPID = item.loadUnaligned(fromByteOffset: XSocket.lastPID, as: pid_t.self)
                socket.effectivePID = item.loadUnaligned(fromByteOffset: XSocket.effectivePID, as: pid_t.self)
                sockets.append(socket)
                current = nil
            default:
                break
            }
            offset += (length + 7) & ~7
        }
        return sockets
    }

    static func owner(of origin: RequestOrigin, among sockets: [Socket]) -> Socket? {
        let version = origin.source.address.isIPv6 ? INPCB.ipv6 : INPCB.ipv4
        var best: (socket: Socket, rank: Int)?
        for socket in sockets where socket.localPort == origin.source.port && socket.versions & version != 0 {
            let rank: Int
            if socket.remotePort == origin.destination.port {
                guard socket.local.matches(origin.source.address),
                      socket.remote.matches(origin.destination.address) else { continue }
                return socket
            } else if origin.transport == .udp, socket.remotePort == 0 {
                if socket.local.matches(origin.source.address) {
                    rank = 2
                } else if socket.local.isUnspecified {
                    rank = 1
                } else {
                    continue
                }
            } else {
                continue
            }
            if rank > (best?.rank ?? 0) {
                best = (socket, rank)
            }
        }
        return best?.socket
    }
}
#endif
