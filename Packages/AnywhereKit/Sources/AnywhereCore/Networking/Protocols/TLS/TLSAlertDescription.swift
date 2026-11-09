//
//  TLSAlertDescription.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

package nonisolated enum TLSAlertDescription {
    package static let closeNotify: UInt8 = 0
    package static let unexpectedMessage: UInt8 = 10
    package static let badRecordMac: UInt8 = 20
    package static let recordOverflow: UInt8 = 22
    package static let handshakeFailure: UInt8 = 40
    package static let badCertificate: UInt8 = 42
    package static let unsupportedCertificate: UInt8 = 43
    package static let certificateRevoked: UInt8 = 44
    package static let certificateExpired: UInt8 = 45
    package static let certificateUnknown: UInt8 = 46
    package static let illegalParameter: UInt8 = 47
    package static let unknownCA: UInt8 = 48
    package static let accessDenied: UInt8 = 49
    package static let decodeError: UInt8 = 50
    package static let decryptError: UInt8 = 51
    package static let protocolVersion: UInt8 = 70
    package static let insufficientSecurity: UInt8 = 71
    package static let internalError: UInt8 = 80
    package static let inappropriateFallback: UInt8 = 86
    package static let userCanceled: UInt8 = 90
    package static let missingExtension: UInt8 = 109
    package static let unsupportedExtension: UInt8 = 110
    package static let unrecognizedName: UInt8 = 112
    package static let badCertificateStatusResponse: UInt8 = 113
    package static let unknownPskIdentity: UInt8 = 115
    package static let certificateRequired: UInt8 = 116
    package static let noApplicationProtocol: UInt8 = 120
}
