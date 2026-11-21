//
//  NeighborTable.swift
//  Anywhere
//
//  Created by NodePassProject on 11/19/26.
//

import Foundation

package nonisolated enum NeighborTable {
#if os(macOS)
    package static func hardwareAddresses() -> [UInt32: String] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO]
        var size = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &size, nil, 0) == 0, size > 0 else { return [:] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, UInt32(mib.count), &buffer, &size, nil, 0) == 0 else { return [:] }

        var table: [UInt32: String] = [:]
        let headerSize = MemoryLayout<rt_msghdr>.size
        buffer.withUnsafeBytes { bytes in
            var offset = 0
            while offset + headerSize <= size {
                let length = Int(bytes.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
                guard length >= headerSize, offset + length <= size else { break }
                defer { offset += length }
                let end = offset + length
                let destination = offset + headerSize
                guard destination + 8 <= end, bytes[destination + 1] == UInt8(AF_INET) else { continue }
                let address = UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: destination + 4, as: UInt32.self))
                let destinationLength = Int(bytes[destination])
                let link = destination + (destinationLength == 0 ? 4 : (destinationLength + 3) & ~3)
                guard link + 8 <= end, bytes[link + 1] == UInt8(AF_LINK) else { continue }
                let nameLength = Int(bytes[link + 5])
                let addressLength = Int(bytes[link + 6])
                let start = link + 8 + nameLength
                guard addressLength == 6, start + 6 <= end else { continue }
                table[address] = (0..<6).map { String(format: "%02x", bytes[start + $0]) }.joined(separator: ":")
            }
        }
        return table
    }
#else
    package static func hardwareAddresses() -> [UInt32: String] { [:] }
#endif
}
