//
//  VLESSProtocol.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation

package nonisolated enum VLESSCommand: UInt8 {
    case tcp = 0x01
    case udp = 0x02
    case mux = 0x03
    
    package init(_ network: ProxyNetwork, isMultiplexerCarrier: Bool) {
        guard !isMultiplexerCarrier else {
            self = .mux
            return
        }
        self = switch network {
        case .tcp: .tcp
        case .udp: .udp
        }
    }
}

package nonisolated enum VLESSAddressType: UInt8 {
    case ipv4 = 0x01
    case domain = 0x02
    case ipv6 = 0x03
}

package nonisolated struct VLESSProtocol {

    package static let version: UInt8 = 0
    
    package static let muxCoolHost = "v1.mux.cool"
    package static let muxCoolPort: UInt16 = 666
    
    private static func encodeAddons(flow: String?) -> Data {
        guard let flow = flow, !flow.isEmpty else {
            return Data()
        }

        var data = Data()
        data.append(0x0A)
        let flowBytes = flow.data(using: .utf8) ?? Data()
        data.append(UInt8(flowBytes.count))
        data.append(flowBytes)
        return data
    }
    
    package static func encodeRequestHeader(
        uuid: UUID,
        command: VLESSCommand,
        destinationAddress: String,
        destinationPort: UInt16,
        flow: String? = nil
    ) -> Data {
        return encodeRequestHeaderSwift(
            uuid: uuid,
            command: command,
            destinationAddress: destinationAddress,
            destinationPort: destinationPort,
            flow: flow
        )
    }

    private static func encodeRequestHeaderSwift(
        uuid: UUID,
        command: VLESSCommand,
        destinationAddress: String,
        destinationPort: UInt16,
        flow: String?
    ) -> Data {
        var data = Data()

        data.append(Self.version)

        let uuidBytes = uuid.uuid
        data.append(contentsOf: [
            uuidBytes.0, uuidBytes.1, uuidBytes.2, uuidBytes.3,
            uuidBytes.4, uuidBytes.5, uuidBytes.6, uuidBytes.7,
            uuidBytes.8, uuidBytes.9, uuidBytes.10, uuidBytes.11,
            uuidBytes.12, uuidBytes.13, uuidBytes.14, uuidBytes.15
        ])

        let addons = encodeAddons(flow: flow)
        data.append(UInt8(addons.count))
        if !addons.isEmpty {
            data.append(addons)
        }

        data.append(command.rawValue)

        if command != .mux {
            data.append(UInt8(destinationPort >> 8))
            data.append(UInt8(destinationPort & 0xFF))

            if let ipv4 = parseIPv4(destinationAddress) {
                data.append(VLESSAddressType.ipv4.rawValue)
                data.append(contentsOf: ipv4)
            } else if let ipv6 = parseIPv6(destinationAddress) {
                data.append(VLESSAddressType.ipv6.rawValue)
                data.append(contentsOf: ipv6)
            } else {
                let domainData = destinationAddress.data(using: .utf8) ?? Data()
                data.append(VLESSAddressType.domain.rawValue)
                data.append(UInt8(domainData.count))
                data.append(domainData)
            }
        }

        return data
    }
    
    package static func decodeResponseHeader(data: Data) throws -> Int {
        guard data.count >= 2 else {
            return 0
        }

        let startIdx = data.startIndex
        let version = data[startIdx]
        
        guard version == Self.version else {
            return 0
        }

        let addonsLength = Int(data[data.index(startIdx, offsetBy: 1)])
        let totalLength = 2 + addonsLength

        guard data.count >= totalLength else {
            return 0
        }

        return totalLength
    }

    private static func parseIPv4(_ address: String) -> [UInt8]? {
        var addr = in_addr()
        guard inet_pton(AF_INET, address, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
    
    private static func parseIPv6(_ address: String) -> [UInt8]? {
        var clean = address
        if clean.hasPrefix("[") && clean.hasSuffix("]") {
            clean = String(clean.dropFirst().dropLast())
        }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, clean, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}
