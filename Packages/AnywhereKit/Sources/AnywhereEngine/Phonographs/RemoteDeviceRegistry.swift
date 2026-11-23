//
//  RemoteDeviceRegistry.swift
//  Anywhere
//
//  Created by NodePassProject on 11/19/26.
//

import Foundation
import Synchronization
import AnywhereIP
import AnywhereCore

package nonisolated final class RemoteDeviceRegistry: Sendable {
    package final class Device: Sendable {
        fileprivate let firstSeen: CFAbsoluteTime
        fileprivate let lastActive: Mutex<CFAbsoluteTime>
        fileprivate let connectionCount = Atomic<Int>(0)
        fileprivate let bytesIn = Atomic<Int64>(0)
        fileprivate let bytesOut = Atomic<Int64>(0)

        fileprivate init(now: CFAbsoluteTime) {
            firstSeen = now
            lastActive = Mutex(now)
        }

        package func closeConnection() {
            connectionCount.wrappingSubtract(1, ordering: .relaxed)
            let now = CFAbsoluteTimeGetCurrent()
            lastActive.withLock { $0 = now }
        }

        package func addBytesIn(_ count: Int) {
            bytesIn.wrappingAdd(Int64(count), ordering: .relaxed)
        }

        package func addBytesOut(_ count: Int) {
            bytesOut.wrappingAdd(Int64(count), ordering: .relaxed)
        }

        fileprivate func isExpired(now: CFAbsoluteTime) -> Bool {
            connectionCount.load(ordering: .relaxed) <= 0
                && now - lastActive.withLock({ $0 }) > TunnelConstants.remoteDeviceRetentionInterval
        }
    }

    private let devices = Mutex<[IPAddress.V4: Device]>([:])

    package init() {}

    package func openConnection(from address: IPAddress) -> Device? {
        guard case .v4(let address) = address else { return nil }
        let now = CFAbsoluteTimeGetCurrent()
        return devices.withLock { devices in
            if let device = devices[address] {
                device.connectionCount.wrappingAdd(1, ordering: .relaxed)
                device.lastActive.withLock { $0 = now }
                return device
            }
            if devices.count >= TunnelConstants.remoteDeviceCapacity {
                Self.prune(&devices, now: now)
                guard devices.count < TunnelConstants.remoteDeviceCapacity else { return nil }
            }
            let device = Device(now: now)
            device.connectionCount.store(1, ordering: .relaxed)
            devices[address] = device
            return device
        }
    }

    package func remove(_ address: String) {
        guard case .v4(let address) = SourcePolicy.ipv4Address(address) else { return }
        devices.withLock { $0[address] = nil }
    }

    package func snapshot() -> [TunnelRemoteDevice] {
        let now = CFAbsoluteTimeGetCurrent()
        let devices = devices.withLock { devices in
            Self.prune(&devices, now: now)
            return devices
        }
        guard !devices.isEmpty else { return [] }
        let hardwareAddresses = NeighborTable.hardwareAddresses()
        return devices.map { address, device in
            TunnelRemoteDevice(
                address: IPAddress.v4(address).description,
                hardwareAddress: hardwareAddresses[address.rawValue],
                connectionCount: max(0, device.connectionCount.load(ordering: .relaxed)),
                bytesIn: device.bytesIn.load(ordering: .relaxed),
                bytesOut: device.bytesOut.load(ordering: .relaxed),
                firstSeen: device.firstSeen,
                lastActive: device.lastActive.withLock { $0 }
            )
        }
    }

    private static func prune(_ devices: inout [IPAddress.V4: Device], now: CFAbsoluteTime) {
        for (address, device) in devices where device.isExpired(now: now) {
            devices[address] = nil
        }
    }
}
