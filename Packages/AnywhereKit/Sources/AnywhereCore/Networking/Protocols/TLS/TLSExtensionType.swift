//
//  TLSExtensionType.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

package nonisolated enum TLSExtensionType {
    package static let serverName: UInt16 = 0
    package static let supportedGroups: UInt16 = 10
    package static let signatureAlgorithms: UInt16 = 13
    package static let applicationLayerProtocolNegotiation: UInt16 = 16
    package static let extendedMasterSecret: UInt16 = 23
    package static let preSharedKey: UInt16 = 41
    package static let earlyData: UInt16 = 42
    package static let supportedVersions: UInt16 = 43
    package static let preSharedKeyKexModes: UInt16 = 45
    package static let keyShare: UInt16 = 51
    package static let quicTransportParameters: UInt16 = 57
    package static let ticketRequest: UInt16 = 58
    package static let renegotiationInfo: UInt16 = 0xFF01
}
