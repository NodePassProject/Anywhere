//
//  VLESSEncryption.swift
//  Anywhere
//
//  Created by NodePassProject on 5/10/26.
//

import Foundation

package nonisolated struct VLESSEncryptionConfig: Equatable, Hashable {

    package enum XORMode: UInt8 {
        case native = 0
        case xorpub = 1
        case random = 2
    }

    package enum RTTMode {
        case oneRTT
        case zeroRTT
    }

    package let xorMode: XORMode
    package let rttMode: RTTMode
    package let padding: String
    package let publicKeys: [Data]

    package var seconds: UInt32 {
        rttMode == .zeroRTT ? 1 : 0
    }

    package static func parse(_ string: String) throws -> VLESSEncryptionConfig? {
        if string.isEmpty || string == "none" {
            return nil
        }

        let segments = string.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count >= 4 else {
            throw AnywhereError.parse(.proxyURI(.missingFields))
        }
        guard segments[0] == "mlkem768x25519plus" else {
            throw AnywhereError.parse(.proxyURI(.unsupportedScheme(nil)))
        }

        let xorMode: XORMode
        switch segments[1] {
        case "native": xorMode = .native
        case "xorpub": xorMode = .xorpub
        case "random": xorMode = .random
        default:
            throw AnywhereError.parse(.proxyURI(.invalidValue(field: "xorMode", value: String(segments[1]))))
        }

        let rttMode: RTTMode
        switch segments[2] {
        case "1rtt": rttMode = .oneRTT
        case "0rtt": rttMode = .zeroRTT
        default:
            throw AnywhereError.parse(.proxyURI(.invalidValue(field: "rttMode", value: String(segments[2]))))
        }

        var paddingSegments: [String] = []
        var publicKeys: [Data] = []
        for raw in segments[3...] {
            let segment = String(raw)
            if segment.count < 20 {
                paddingSegments.append(segment)
                continue
            }
            guard let key = Data(base64URLEncoded: segment),
                  key.count == 32 || key.count == 1184 else {
                throw AnywhereError.parse(.proxyURI(.invalidValue(field: "publicKey", value: segment)))
            }
            publicKeys.append(key)
        }

        guard !publicKeys.isEmpty else {
            throw AnywhereError.parse(.proxyURI(.noPublicKeys))
        }

        return VLESSEncryptionConfig(
            xorMode: xorMode,
            rttMode: rttMode,
            padding: paddingSegments.joined(separator: "."),
            publicKeys: publicKeys
        )
    }

    package func encoded() -> String {
        var parts: [String] = ["mlkem768x25519plus"]
        switch xorMode {
        case .native: parts.append("native")
        case .xorpub: parts.append("xorpub")
        case .random: parts.append("random")
        }
        switch rttMode {
        case .oneRTT: parts.append("1rtt")
        case .zeroRTT: parts.append("0rtt")
        }
        if !padding.isEmpty {
            parts.append(padding)
        }
        for key in publicKeys {
            parts.append(key.base64URLEncodedString())
        }
        return parts.joined(separator: ".")
    }
}
