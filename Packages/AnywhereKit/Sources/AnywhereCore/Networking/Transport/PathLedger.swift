//
//  PathLedger.swift
//  Anywhere
//
//  Created by NodePassProject on 11/23/26.
//

import Foundation
import Synchronization

nonisolated private let logger = AnywhereLogger(category: "PathLedger")

package nonisolated final class PathLedger: Sendable {
    package static let shared = PathLedger()

    package final class Enrollment: Sendable {
        fileprivate let descriptor: Int32
        private let queue: DispatchQueue
        private let onPathLost: @Sendable () -> Void
        private let withdrawn = Atomic<Bool>(false)

        fileprivate init(descriptor: Int32, queue: DispatchQueue, onPathLost: @escaping @Sendable () -> Void) {
            self.descriptor = descriptor
            self.queue = queue
            self.onPathLost = onPathLost
        }

        fileprivate func markWithdrawn() {
            withdrawn.store(true, ordering: .releasing)
        }

        fileprivate func notify() {
            queue.async { [self] in
                guard !withdrawn.load(ordering: .acquiring) else { return }
                onPathLost()
            }
        }
    }

    private let enrollments = Mutex<[ObjectIdentifier: Enrollment]>([:])

    private init() {}

    package func enroll(
        descriptor: Int32,
        queue: DispatchQueue,
        onPathLost: @escaping @Sendable () -> Void
    ) -> Enrollment {
        let enrollment = Enrollment(descriptor: descriptor, queue: queue, onPathLost: onPathLost)
        enrollments.withLock { $0[ObjectIdentifier(enrollment)] = enrollment }
        return enrollment
    }

    package func withdraw(_ enrollment: Enrollment) {
        enrollment.markWithdrawn()
        enrollments.withLock { _ = $0.removeValue(forKey: ObjectIdentifier(enrollment)) }
    }

    @discardableResult
    package func abandonStranded() -> Int {
        guard let assigned = Self.assignedAddresses() else { return 0 }
        let stranded: [Enrollment] = enrollments.withLock { enrollments in
            let stranded = enrollments.values.filter { enrollment in
                guard let local = SocketAddress.local(of: enrollment.descriptor)?.hostBytes,
                      local.contains(where: { $0 != 0 }) else { return false }
                return !assigned.contains(local)
            }
            for enrollment in stranded {
                enrollments.removeValue(forKey: ObjectIdentifier(enrollment))
            }
            return stranded
        }
        guard !stranded.isEmpty else { return 0 }
        logger.info(.transport, "Network path changed, resetting \(stranded.count) connections left on the old path")
        for enrollment in stranded { enrollment.notify() }
        return stranded.count
    }

    private static func assignedAddresses() -> Set<[UInt8]>? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return nil }
        defer { freeifaddrs(head) }
        var addresses: Set<[UInt8]> = []
        var cursor = head
        while let entry = cursor {
            cursor = entry.pointee.ifa_next
            guard let address = entry.pointee.ifa_addr else { continue }
            var storage = sockaddr_storage()
            memcpy(&storage, address, min(Int(address.pointee.sa_len), MemoryLayout<sockaddr_storage>.size))
            if let bytes = SocketAddress(storage)?.hostBytes {
                addresses.insert(bytes)
            }
        }
        return addresses
    }
}

nonisolated extension SocketAddress {
    fileprivate var hostBytes: [UInt8] {
        var storage = storage
        return withUnsafePointer(to: &storage) { pointer in
            if isIPv4 {
                return pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    withUnsafeBytes(of: sin.pointee.sin_addr) { Array($0) }
                }
            }
            return pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                var bytes = withUnsafeBytes(of: sin6.pointee.sin6_addr) { Array($0) }
                if bytes[0] == 0xfe, bytes[1] & 0xc0 == 0x80 {
                    bytes[2] = 0
                    bytes[3] = 0
                }
                return bytes
            }
        }
    }
}
