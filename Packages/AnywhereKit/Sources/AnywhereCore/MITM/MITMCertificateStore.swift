//
//  MITMCertificateStore.swift
//  Anywhere
//
//  Created by NodePassProject on 5/3/26.
//

import Foundation
import CryptoKit
import Security
import Synchronization

package nonisolated final class MITMCertificateStore: Sendable {
    package init() {}


    // MARK: - Configuration

    private static let accessGroup = AWCore.Identifier.appGroupSuite

    private static let service = "com.argsment.Anywhere.MITM"

    private static let privateKeyTag = "\(service).caPrivateKey".data(using: .utf8)!
    private static let certificateAccount = "\(service).caCertificate"
    private static let serialAccount = "\(service).caSerial"

    private static let caSubjectCN = "Anywhere Root Certificate"
    private static let caOrganization = "Anywhere"

    package typealias CA = (privateKey: SecKey, certificateDER: Data)

    private let cachedCA = Mutex<CA?>(nil)

    private var storage: (any MITMCertificateStorage)? { AWCore.environment.certificateStorage }

    // MARK: - CA Lifecycle

    package func loadOrCreateCA() throws -> CA {
        try cachedCA.withLock { cache in
            if let existing = try? loadCACachedUnlocked(&cache) {
                return existing
            }
            do {
                return try generateCAUnlocked(&cache)
            } catch {
                // The App Group keychain is shared with the extension (the lock is
                // intra-process): either the other process won the race (re-read), or
                // an orphaned key from a failed cert write hit errSecDuplicateItem (drop it).
                if let existing = try? loadCACachedUnlocked(&cache) {
                    return existing
                }
                // Non-duplicate failures leave no key, so surface the real error.
                guard (try? readPrivateKeyUnlocked()) != nil else { throw error }
                deletePrivateKey()
                return try generateCAUnlocked(&cache)
            }
        }
    }

    package func loadCA() -> CA? {
        cachedCA.withLock { cache in try? loadCACachedUnlocked(&cache) }
    }

    package func reloadCA() -> Bool {
        cachedCA.withLock { cache in
            let previous = cache?.certificateDER
            cache = nil
            return (try? loadCACachedUnlocked(&cache))?.certificateDER != previous
        }
    }

    @discardableResult
    package func regenerate() throws -> CA {
        try cachedCA.withLock { cache in
            deleteUnlocked(&cache)
            return try generateCAUnlocked(&cache)
        }
    }

    package func delete() {
        cachedCA.withLock { cache in deleteUnlocked(&cache) }
    }

    // MARK: - Import

    @discardableResult
    package func importCA(pkcs12: Data, password: String) throws -> CA {
        let imported = try decodePKCS12(pkcs12, password: password)
        do {
            try evaluateTestLeaf(ca: imported, anchoredToCA: true)
        } catch {
            throw AnywhereError.certificate(.unusableAuthority(detail: AnywhereError.describe(error)))
        }
        return try cachedCA.withLock { cache in
            deleteUnlocked(&cache)
            do {
                try writePrivateKeyUnlocked(imported.privateKey)
                try writeCertificateUnlocked(imported.certificateDER)
                return try loadCAUnlocked()
            } catch {
                deleteUnlocked(&cache)
                throw error
            }
        }
    }

    private func decodePKCS12(_ data: Data, password: String) throws -> CA {
        let options: [String: Any] = [
            kSecImportExportPassphrase as String: password,
            kSecImportToMemoryOnly as String: true,
        ]
        var result: CFArray?
        let status = SecPKCS12Import(data as CFData, options as CFDictionary, &result)
        guard status == errSecSuccess else {
            throw AnywhereError.certificate(status == errSecAuthFailed ? .incorrectPassword : .importFailed(status: status))
        }
        for item in (result as? [[String: Any]]) ?? [] {
            guard let value = item[kSecImportItemIdentity as String] as CFTypeRef?,
                  CFGetTypeID(value) == SecIdentityGetTypeID() else { continue }
            let identity = value as! SecIdentity
            var certificate: SecCertificate?
            var privateKey: SecKey?
            guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate,
                  SecIdentityCopyPrivateKey(identity, &privateKey) == errSecSuccess, let privateKey else { continue }
            return (privateKey, SecCertificateCopyData(certificate) as Data)
        }
        throw AnywhereError.certificate(.missingCAComponents)
    }

    // MARK: - Trust State

    package func isCATrusted() -> Bool {
        guard let ca = loadCA() else {
            return false
        }
        if let isTrusted = storage?.isTrusted {
            return isTrusted
        }
        return (try? evaluateTestLeaf(ca: ca, anchoredToCA: false)) != nil
    }

    package func certificateName() -> String? {
        guard let certificateDER = loadCA()?.certificateDER,
              let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData) else {
            return nil
        }
        return SecCertificateCopySubjectSummary(certificate) as String?
    }

    private func evaluateTestLeaf(ca: CA, anchoredToCA: Bool) throws {
        let testHost = "anywhere-mitm-trust-check.invalid"
        let leafKey = P256.Signing.PrivateKey()
        let now = Date()

        let leafDER = try X509Builder.buildLeafCertificate(
            leafPublicKey: leafKey.publicKey,
            caPrivateKey: ca.privateKey,
            caCertificateDER: ca.certificateDER,
            hostname: testHost,
            serial: randomSerial(),
            notBefore: now.addingTimeInterval(-60),
            notAfter: now.addingTimeInterval(60 * 60)
        )

        guard let leafCertificate = SecCertificateCreateWithData(nil, leafDER as CFData),
              let caCertificate = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) else {
            throw AnywhereError.certificate(.asn1ParseFailed(detail: "Certificate could not be decoded"))
        }

        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, testHost as CFString)
        let chain: [SecCertificate] = [leafCertificate, caCertificate]
        let status = SecTrustCreateWithCertificates(chain as CFArray, policy, &trust)
        guard status == errSecSuccess, let trust else {
            throw AnywhereError.certificate(.keychainReadFailed(status: status))
        }
        if anchoredToCA {
            SecTrustSetAnchorCertificates(trust, [caCertificate] as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            throw error ?? AnywhereError.certificate(.missingCAComponents)
        }
    }

    // MARK: - Export

    package func exportCertificateDER() -> Data? {
        loadCA()?.certificateDER
    }

    package func exportMobileConfig() -> Data? {
        guard let (caPrivateKey, certificateDER) = loadCA() else { return nil }

        let fingerprint = SHA256.hash(data: certificateDER).prefix(8).map { String(format: "%02x", $0) }.joined()
        let identifier = "com.argsment.Anywhere.mitm.root.\(fingerprint)"
        let payloadIdentifier = "\(identifier).payload"
        let payloadUUID = UUID().uuidString
        let outerUUID = UUID().uuidString

        let plist: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": identifier,
            "PayloadUUID": outerUUID,
            "PayloadDisplayName": "Anywhere Root Certificate",
            "PayloadDescription": "Installs Anywhere Root Certificate.",
            "PayloadOrganization": "Anywhere",
            "PayloadContent": [
                [
                    "PayloadType": "com.apple.security.root",
                    "PayloadVersion": 1,
                    "PayloadIdentifier": payloadIdentifier,
                    "PayloadUUID": payloadUUID,
                    "PayloadDisplayName": "Anywhere Root Certificate",
                    "PayloadDescription": "The CA is used in Anywhere app.",
                    "PayloadCertificateFileName": "AnywhereRootCertificate.cer",
                    "PayloadContent": certificateDER,
                ]
            ]
        ]

        guard let profileData = try? PropertyListSerialization.data(
            fromPropertyList: plist,
            format: .xml,
            options: 0
        ) else {
            return nil
        }

        return (try? signProfile(profileData, caPrivateKey: caPrivateKey, caCertificateDER: certificateDER)) ?? profileData
    }

    private func signProfile(_ profileData: Data, caPrivateKey: SecKey, caCertificateDER: Data) throws -> Data {
        let signingKey = try makeEphemeralSigningKey()
        let now = Date()
        let notAfter = Calendar(identifier: .gregorian).date(byAdding: .year, value: 1, to: now)
            ?? now.addingTimeInterval(60 * 60 * 24 * 365)

        let leafDER = try X509Builder.buildSigningCertificate(
            signingKey: signingKey,
            caPrivateKey: caPrivateKey,
            caCertificateDER: caCertificateDER,
            commonName: "Anywhere Profile Signing",
            serial: randomSerial(),
            notBefore: now.addingTimeInterval(-60 * 60),
            notAfter: notAfter
        )

        return try X509Builder.buildSignedProfile(
            profileData: profileData,
            signerPrivateKey: signingKey,
            signerCertificateDER: leafDER,
            certificates: [leafDER, caCertificateDER]
        )
    }

    private func makeEphemeralSigningKey() throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let message = (error?.takeRetainedValue()).flatMap { CFErrorCopyDescription($0) as String? } ?? "unknown"
            throw AnywhereError.certificate(.keyGenerationFailed(detail: message))
        }
        return key
    }

    // MARK: - Leaf Signing Inputs

    /// Returns a fresh 16-byte random serial. Randomness, not a shared counter:
    /// two App Group processes could mint duplicates (RFC 5280 §4.1.2.2).
    package func nextSerial() -> Data {
        randomSerial()
    }

    // MARK: - Private — CA load / generate / delete

    private func loadCACachedUnlocked(_ cache: inout CA?) throws -> CA {
        if let cache { return cache }
        let loaded = try loadCAUnlocked()
        cache = loaded
        return loaded
    }

    private func loadCAUnlocked() throws -> CA {
        let certificate = try readCertificateUnlocked()
        let key = try readPrivateKeyUnlocked()
        return (key, certificate)
    }

    private func generateCAUnlocked(_ cache: inout CA?) throws -> CA {
        let privateKey = try generatePrivateKey()
        let now = Date()
        let notAfter = Calendar(identifier: .gregorian).date(byAdding: .year, value: 10, to: now) ?? now.addingTimeInterval(60 * 60 * 24 * 365 * 10)
        let serial = randomSerial()

        do {
            let certificateDER = try X509Builder.buildCACertificate(
                privateKey: privateKey,
                subjectCN: Self.caSubjectCN,
                organization: Self.caOrganization,
                serial: serial,
                notBefore: now.addingTimeInterval(-60 * 60),
                notAfter: notAfter
            )
            try writeCertificateUnlocked(certificateDER)
            let ca: CA = (privateKey: privateKey, certificateDER: certificateDER)
            cache = ca
            return ca
        } catch {
            // The key was already persisted (kSecAttrIsPermanent); delete it or
            // the next call hits errSecDuplicateItem on the same tag.
            deletePrivateKey()
            throw AnywhereError.certificate(.buildFailed(underlying: error))
        }
    }

    private func deleteUnlocked(_ cache: inout CA?) {
        cache = nil
        deletePrivateKey()
        deleteCertificate()
        deleteSerial()
    }

    // MARK: - Private — Keychain (Private Key)

    private func generatePrivateKey() throws -> SecKey {
        if let storage {
            return try storage.generatePrivateKey()
        }
        if let key = tryGenerateSecureEnclaveKey() {
            return key
        }
        return try generateSoftwareKey()
    }

    private func tryGenerateSecureEnclaveKey() -> SecKey? {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &error
        ) else {
            _ = error?.takeRetainedValue()
            return nil
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrAccessControl as String: access,
                kSecAttrApplicationTag as String: Self.privateKeyTag,
                kSecAttrAccessGroup as String: Self.accessGroup,
            ]
        ]
        var keyError: Unmanaged<CFError>?
        let key = SecKeyCreateRandomKey(attributes as CFDictionary, &keyError)
        if key == nil { _ = keyError?.takeRetainedValue() }
        return key
    }

    private func generateSoftwareKey() throws -> SecKey {
        // Fallback when the Secure Enclave is unavailable (simulator, older devices).
        // Non-extractable, non-synchronizable, ThisDeviceOnly: the CA key signs every
        // MITM leaf, so it must never leave the device.
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrIsExtractable as String: false,
                kSecAttrSynchronizable as String: false,
                kSecAttrApplicationTag as String: Self.privateKeyTag,
                kSecAttrAccessGroup as String: Self.accessGroup,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let message = (error?.takeRetainedValue()).flatMap { CFErrorCopyDescription($0) as String? } ?? "unknown"
            throw AnywhereError.certificate(.keyGenerationFailed(detail: message))
        }
        return key
    }

    private func writePrivateKeyUnlocked(_ key: SecKey) throws {
        if let storage {
            try storage.writePrivateKey(key)
            return
        }
        deletePrivateKey()
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: key,
            kSecAttrApplicationTag as String: Self.privateKeyTag,
            kSecAttrAccessGroup as String: Self.accessGroup,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw AnywhereError.certificate(.keychainWriteFailed(status: status))
        }
    }

    private func readPrivateKeyUnlocked() throws -> SecKey {
        if let storage {
            return try storage.readPrivateKey()
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.privateKeyTag,
            kSecReturnRef as String: true,
            kSecAttrAccessGroup as String: Self.accessGroup,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let item, CFGetTypeID(item) == SecKeyGetTypeID() else {
            throw AnywhereError.certificate(.keychainReadFailed(status: status))
        }
        return item as! SecKey
    }

    private func deletePrivateKey() {
        if let storage {
            storage.deletePrivateKey()
            return
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.privateKeyTag,
            kSecAttrAccessGroup as String: Self.accessGroup,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Private — Keychain (Certificate)

    private func writeCertificateUnlocked(_ data: Data) throws {
        if let storage {
            try storage.writeCertificate(data)
            return
        }
        deleteCertificate()
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.certificateAccount,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrAccessGroup as String: Self.accessGroup,
        ]
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw AnywhereError.certificate(.keychainWriteFailed(status: status))
        }
    }

    private func readCertificateUnlocked() throws -> Data {
        if let storage {
            return try storage.readCertificate()
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.certificateAccount,
            kSecReturnData as String: true,
            kSecAttrAccessGroup as String: Self.accessGroup,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw AnywhereError.certificate(.keychainReadFailed(status: status))
        }
        return data
    }

    private func deleteCertificate() {
        if let storage {
            storage.deleteCertificate()
            return
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.certificateAccount,
            kSecAttrAccessGroup as String: Self.accessGroup,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Private — Keychain (Legacy serial item)

    /// Purges the legacy monotonic-counter serial item left behind by old installs; serials are now random.
    private func deleteSerial() {
        guard storage == nil else { return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.serialAccount,
            kSecAttrAccessGroup as String: Self.accessGroup,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Helpers

    private func randomSerial() -> Data {
        for _ in 0..<3 {
            var bytes = Data(count: 16)
            let status = bytes.withUnsafeMutableBytes { pointer in
                SecRandomCopyBytes(kSecRandomDefault, 16, pointer.baseAddress!)
            }
            if status == errSecSuccess {
                return bytes
            }
        }
        // SecRandomCopyBytes failed repeatedly (extremely rare); a zero buffer would
        // collapse every serial to 1. A v4 UUID gives 122 random bits, never all-zero.
        return withUnsafeBytes(of: UUID().uuid) { Data($0) }
    }
}
