//
//  TLSSignatureScheme.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation
import CryptoKit
import Security

package nonisolated enum TLSSignatureScheme {
    package static let rsa_pkcs1_sha1: UInt16 = 0x0201
    package static let ecdsa_sha1: UInt16 = 0x0203
    package static let rsa_pkcs1_sha256: UInt16 = 0x0401
    package static let rsa_pkcs1_sha384: UInt16 = 0x0501
    package static let rsa_pkcs1_sha512: UInt16 = 0x0601
    package static let ecdsa_secp256r1_sha256: UInt16 = 0x0403
    package static let ecdsa_secp384r1_sha384: UInt16 = 0x0503
    package static let ecdsa_secp521r1_sha512: UInt16 = 0x0603
    package static let rsa_pss_rsae_sha256: UInt16 = 0x0804
    package static let rsa_pss_rsae_sha384: UInt16 = 0x0805
    package static let rsa_pss_rsae_sha512: UInt16 = 0x0806
    package static let ed25519: UInt16 = 0x0807

    package static let tls13HandshakeSignatureAlgorithms: Set<UInt16> = [
        ecdsa_secp256r1_sha256,
        ecdsa_secp384r1_sha384,
        ecdsa_secp521r1_sha512,
        rsa_pss_rsae_sha256,
        rsa_pss_rsae_sha384,
        rsa_pss_rsae_sha512,
    ]

    package static func secKeyAlgorithm(for scheme: UInt16) -> SecKeyAlgorithm {
        switch scheme {
        case ecdsa_secp256r1_sha256: return .ecdsaSignatureMessageX962SHA256
        case ecdsa_secp384r1_sha384: return .ecdsaSignatureMessageX962SHA384
        case ecdsa_secp521r1_sha512: return .ecdsaSignatureMessageX962SHA512
        case ecdsa_sha1:             return .ecdsaSignatureMessageX962SHA1
        case rsa_pss_rsae_sha256:    return .rsaSignatureMessagePSSSHA256
        case rsa_pss_rsae_sha384:    return .rsaSignatureMessagePSSSHA384
        case rsa_pss_rsae_sha512:    return .rsaSignatureMessagePSSSHA512
        case rsa_pkcs1_sha256:       return .rsaSignatureMessagePKCS1v15SHA256
        case rsa_pkcs1_sha384:       return .rsaSignatureMessagePKCS1v15SHA384
        case rsa_pkcs1_sha512:       return .rsaSignatureMessagePKCS1v15SHA512
        case rsa_pkcs1_sha1:         return .rsaSignatureMessagePKCS1v15SHA1
        default:                     return .rsaSignatureMessagePSSSHA256
        }
    }
}

package nonisolated enum TLS13CertificateVerifier {
    package static func verify(
        transcriptBeforeCertVerify: Data?,
        algorithm: UInt16,
        signature: Data?,
        serverCertificates: [SecCertificate],
        keyDerivation: TLS13KeyDerivation?
    ) -> Error? {
        guard let keyDerivation else {
            return AnywhereError.tls(.handshakeFailed(detail: "Missing key derivation"))
        }

        guard let transcript = transcriptBeforeCertVerify,
              let signature,
              let serverCert = serverCertificates.first else {
            return AnywhereError.tls(.certificateValidationFailed(detail: "Full handshake missing CertificateVerify"))
        }

        guard TLSSignatureScheme.tls13HandshakeSignatureAlgorithms.contains(algorithm) else {
            return AnywhereError.tls(.certificateValidationFailed(detail: "CertificateVerify algorithm not permitted"))
        }

        guard let serverPublicKey = SecCertificateCopyKey(serverCert) else {
            return AnywhereError.tls(.certificateValidationFailed(detail: "Failed to extract public key from certificate"))
        }

        let content = signedContent(transcriptHash: keyDerivation.transcriptHash(transcript))

        var error: Unmanaged<CFError>?
        let isValid = SecKeyVerifySignature(
            serverPublicKey,
            TLSSignatureScheme.secKeyAlgorithm(for: algorithm),
            content as CFData,
            signature as CFData,
            &error
        )

        guard isValid else {
            let message = error?.takeRetainedValue().localizedDescription ?? "Signature verification failed"
            return AnywhereError.tls(.certificateValidationFailed(detail: "CertificateVerify failed: \(message)"))
        }

        return nil
    }

    package static func verify(
        transcriptBeforeCertVerify: Data?,
        algorithm: UInt16,
        signature: Data?,
        pinnedPublicKey: Data?,
        keyDerivation: TLS13KeyDerivation?
    ) -> Error? {
        guard let keyDerivation else {
            return AnywhereError.tls(.handshakeFailed(detail: "Missing key derivation"))
        }

        guard let transcript = transcriptBeforeCertVerify, let signature else {
            return AnywhereError.tls(.handshakeFailed(detail: "Full handshake missing CertificateVerify"))
        }

        guard let pinnedPublicKey else {
            return AnywhereError.tls(.handshakeFailed(detail: "Pinned server key unavailable"))
        }

        let content = signedContent(transcriptHash: keyDerivation.transcriptHash(transcript))

        let isValid: Bool
        switch algorithm {
        case TLSSignatureScheme.ed25519:
            guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pinnedPublicKey) else {
                return AnywhereError.tls(.handshakeFailed(detail: "Pinned server key is not an Ed25519 key"))
            }
            isValid = key.isValidSignature(signature, for: content)
        default:
            return AnywhereError.tls(.handshakeFailed(detail: "CertificateVerify algorithm not supported with a pinned key"))
        }

        guard isValid else {
            return AnywhereError.tls(.handshakeFailed(detail: "CertificateVerify does not match the pinned server key"))
        }

        return nil
    }

    private static func signedContent(transcriptHash: Data) -> Data {
        var content = Data(repeating: 0x20, count: 64)
        content.append("TLS 1.3, server CertificateVerify".data(using: .ascii)!)
        content.append(0x00)
        content.append(transcriptHash)
        return content
    }
}
