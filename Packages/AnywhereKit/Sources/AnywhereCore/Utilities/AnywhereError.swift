//
//  AnywhereError.swift
//  Anywhere
//
//  Created by NodePassProject on 7/19/26.
//

import Foundation

package nonisolated enum AnywhereError: Error {
    case certificate(Certificate)
    case diagnostics(Diagnostics)
    case dns(DNS)
    case mitm(MITM)
    case parse(Parse)
    case proxy(Wire, Proxy)
    case quic(QUIC)
    case routing(Routing)
    case store(Store)
    case subscription(Subscription)
    case transport(Transport)
    case tls(TLS)
    case tunnel(Tunnel)
    
    // MARK: Certificate

    package enum Certificate: Sendable {
        case keyGenerationFailed(detail: String)
        case keychainWriteFailed(status: OSStatus)
        case keychainReadFailed(status: OSStatus)
        case missingCAComponents
        case buildFailed(underlying: any Error)
        case signingFailed(detail: String)
        case publicKeyExportFailed
        case invalidPublicKey
        case asn1ParseFailed(detail: String)
        case importFailed(status: OSStatus)
        case incorrectPassword
        case unusableAuthority(detail: String)
        case privateKeyNotExportable
        case exportFailed(status: OSStatus)
    }
    
    // MARK: Diagnostics

    package enum Diagnostics: Sendable, Equatable {
        case latencyProbeFailed(status: String)
    }
    
    // MARK: DNS

    package enum DNS: Sendable, Equatable {
        case resolutionFailed(host: String?, detail: String?)
        case noAddresses(host: String)
        case malformedResponse
        case timedOut(host: String)
    }
    
    // MARK: MITM

    package enum MITM: Sendable, Equatable {
        case notHTTP
        case responseTooLarge(limit: Int)
        case scriptBudgetExceeded(limit: Int)
        case scriptStoreCapacityExceeded
        case scriptStoreWriteFailed
        case scriptMessageMalformed(detail: String)
        case invalidScriptRequest
        case upstreamHandshakeTimeout
        case requestHeadersTooLarge
        case needsHTTP1Fallback
        case rewriteRulesCorrupted(BinaryPayload)
        case profileServerBindFailed
    }
    
    // MARK: Parse

    package enum Parse: Sendable, Equatable {
        case invalidURL(String)
        case proxyURI(ProxyURI)
        case ajson(detail: String)
        case yaml(detail: String)
        case clashConfigMissingProxies

        package enum ProxyURI: Sendable, Equatable {
            case unsupportedScheme(String?)
            case missingFields
            case invalidValue(field: String, value: String)
            case noPublicKeys
        }
    }
    
    // MARK: Proxy

    package enum Proxy: Sendable, Equatable {
        case invalidConfiguration(detail: String)
        case notReady
        case handshakeFailed(detail: String)
        case authenticationRequired
        case authenticationRejected(status: Int?, detail: String?)
        case tunnelRejected(detail: String)
        case protocolViolation(detail: String)
        case upgradeFailed(detail: String)
        case rpcFailed(status: Int, method: String, message: String?)
        case streamClosed
        case connectionClosed(detail: String?)
        case webSocketClosed(code: UInt16, reason: String)
        case streamReset(code: UInt32)
        case goaway
        case streamIDsExhausted
        case flowRejected(code: UInt8)
        case openTimeout
        case unsupported(feature: String)
        case datagramTooLarge(maxFrame: Int, headerSize: Int)
        case packetTooLarge
        case cipher(Cipher)

        package enum Cipher: Sendable, Equatable {
            case unsupportedMethod(String)
            case invalidKey
            case encryptionFailed
            case decryptionFailed
            case staleTimestamp
            case replayedSalt
            case malformedHeader
        }
    }
    
    package enum Wire: String, Sendable {
        case anyTLS = "AnyTLS"
        case direct = "Direct"
        case grpc = "gRPC"
        case http11 = "HTTP/1.1"
        case http2 = "HTTP/2"
        case http3 = "HTTP/3"
        case httpConnect = "HTTP"
        case httpUpgrade = "HTTPUpgrade"
        case hysteria = "Hysteria"
        case nowhere = "Nowhere"
        case rfc = "RFC"
        case shadowsocks = "Shadowsocks"
        case socks5 = "SOCKS5"
        case sudoku = "Sudoku"
        case trojan = "Trojan"
        case vless = "VLESS"
        case vlessEncryption = "VLESS Encryption"
        case webSocket = "WebSocket"
        case xhttp = "XHTTP"
    }
    
    // MARK: QUIC

    package enum QUIC: Sendable, Equatable {
        case connectionFailed(detail: String)
        case handshakeFailed(detail: String)
        case streamFailed(detail: String)
        case streamReset(applicationCode: UInt64)
        case streamClosedWithError(applicationCode: UInt64)
        case datagramTooLarge(limit: Int)
        case datagramQueueFull
        case timedOut
        case closed(graceful: Bool)
    }
    
    // MARK: Routing

    package enum Routing: Sendable, Equatable {
        case rejectedByRule(host: String)
        case dropped
        case payloadCorrupted(BinaryPayload)
    }
    
    // MARK: Store

    package enum Store: Sendable {
        package enum Resource: String, Sendable {
            case configurations, chains, groups, subscriptions, certificates
            case routingRuleSets, mitmRuleSets, routingDatabase
            case routingPayload, mitmPayload, scripts, settings
        }

        case loadFailed(Resource, underlying: any Error)
        case saveFailed(Resource, underlying: any Error)
        case missing(Resource)
        case corrupted(Resource, detail: String?)
        case syncFailed(underlying: any Error)
    }

    // MARK: Subscription

    package enum Subscription: Sendable {
        case invalidURL
        case noConfigurations
        case fetchFailed(underlying: any Error)
    }

    // MARK: Transport

    package enum Transport: Sendable, Equatable {
        package enum Operation: String, Sendable {
            case connect, send, receive, close
        }

        case posix(Operation, errno: Int32)
        case notConnected
        case connectionFailed(endpoint: String?, detail: String)
        case timedOut(Operation, endpoint: String?, detail: String?)
        case terminated
        case writeFailed(pending: Int, sndbuf: Int)
    }

    // MARK: TLS

    package enum TLS: Sendable, Equatable {
        case handshakeFailed(detail: String)
        case certificateValidationFailed(detail: String)
        case unsupportedVersion
        case alert(level: UInt8, code: UInt8)
        case unexpectedAlert
        case helloRetryRequest
        case record(Record)
        case clientHello(ClientHello)
        case ech(ECH)
        case reality(Reality)

        package enum Record: Sendable, Equatable {
            case ciphertextTooShort
            case emptyPlaintext
            case missingContentType
            case invalidPadding
            case encryptionFailed
            case ivGenerationFailed
            case authenticationFailed
            case macVerificationFailed
            case malformed(detail: String)
            case connectionUnavailable
        }

        package enum ClientHello: Sendable, Equatable {
            case truncated
            case notHandshake
            case notClientHello
            case lengthMismatch
            case malformed(detail: String)
        }

        package enum ECH: Sendable, Equatable {
            case malformedConfigList
            case malformedConfig
            case malformedInnerHello
            case noCompatibleConfig
            case noCompatibleCipherSuite
            case unsupportedKEM
            case unsupportedKDF
            case unsupportedAEAD
            case invalidPublicKey
            case hpkeSetupFailed
            case sealFailed
            case rejected(retryConfigList: Data?)
            case tls12Negotiated
        }

        package enum Reality: Sendable, Equatable {
            case invalidPublicKey
            case authenticationFailed
            case decryptionFailed
        }
    }

    package enum BinaryPayload: Sendable, Equatable {
        case badMagic
        case unsupportedVersion
        case truncated
        case malformed
    }

    // MARK: Tunnel

    package enum Tunnel: Sendable {
        case invalidConfiguration
        case settingsApplyFailed(underlying: any Error)
        case ipcFailed(underlying: any Error)
        case sessionUnavailable
    }
}

// MARK: - Descriptions

nonisolated extension AnywhereError: LocalizedError {
    package var errorDescription: String? {
        scope.map { "\($0.rawValue): \(conciseDescription)" } ?? conciseDescription
    }

    package var conciseDescription: String {
        switch self {
        case .dns(let f): f.failureDescription
        case .transport(let f): f.failureDescription
        case .tls(let f): f.failureDescription
        case .quic(let f): f.failureDescription
        case .proxy(_, let f): f.failureDescription
        case .routing(let f): f.failureDescription
        case .mitm(let f): f.failureDescription
        case .certificate(let f): f.failureDescription
        case .store(let f): f.failureDescription
        case .parse(let f): f.failureDescription
        case .subscription(let f): f.failureDescription
        case .tunnel(let f): f.failureDescription
        case .diagnostics(let f): f.failureDescription
        }
    }

    package var scope: LogScope? {
        switch self {
        case .dns: .dns
        case .transport: .transport
        case .tls: .tls
        case .quic: .quic
        case .proxy(let wire, _): LogScope(rawValue: wire.rawValue)
        case .routing: .routing
        case .mitm: .mitm
        case .certificate: .certificate
        case .store: .store
        case .parse: .parse
        case .tunnel: .tunnel
        case .diagnostics: .diagnostics
        case .subscription: nil
        }
    }
}

nonisolated extension AnywhereError.DNS {
    package var failureDescription: String {
        switch self {
        case .resolutionFailed(let host, let detail):
            "resolution failed" + (host.map { " for \($0)" } ?? "") + (detail.map { ": \($0)" } ?? "")
        case .noAddresses(let host): "no addresses for \(host)"
        case .malformedResponse: "malformed response"
        case .timedOut(let host): "resolution timed out for \(host)"
        }
    }
}

nonisolated extension AnywhereError.Transport {
    package var failureDescription: String {
        switch self {
        case .posix(let op, let errno): "\(op.rawValue) failed: \(String(cString: strerror(errno)))"
        case .notConnected: "not connected"
        case .connectionFailed(let endpoint, let detail):
            "connect" + (endpoint.map { " to \($0)" } ?? "") + " failed: \(detail)"
        case .timedOut(let op, let endpoint, let detail):
            "\(op.rawValue) timed out" + (endpoint.map { ": \($0)" } ?? "") + (detail.map { " (\($0))" } ?? "")
        case .terminated: "transport terminated"
        case .writeFailed(let pending, let sndbuf):
            "downlink write failed (pending \(pending), send buffer \(sndbuf))"
        }
    }
}

nonisolated extension AnywhereError.TLS {
    package var failureDescription: String {
        switch self {
        case .handshakeFailed(let detail): "handshake failed: \(detail)"
        case .certificateValidationFailed(let detail): "certificate validation failed: \(detail)"
        case .unsupportedVersion: "unsupported protocol version"
        case .alert(let level, let code): "alert received (level \(level), code \(code))"
        case .unexpectedAlert: "unexpected alert"
        case .helloRetryRequest: "server requested hello retry"
        case .record(let f): f.failureDescription
        case .clientHello(let f): f.failureDescription
        case .ech(let f): f.failureDescription
        case .reality(let f): f.failureDescription
        }
    }
}

nonisolated extension AnywhereError.TLS.Record {
    package var failureDescription: String {
        switch self {
        case .ciphertextTooShort: "record ciphertext too short"
        case .emptyPlaintext: "decrypted record is empty"
        case .missingContentType: "no content type in record"
        case .invalidPadding: "invalid record padding"
        case .encryptionFailed: "record encryption failed"
        case .ivGenerationFailed: "IV generation failed"
        case .authenticationFailed: "record authentication failed"
        case .macVerificationFailed: "record MAC verification failed"
        case .malformed(let detail): "malformed record: \(detail)"
        case .connectionUnavailable: "record connection unavailable"
        }
    }
}

nonisolated extension AnywhereError.TLS.ClientHello {
    package var failureDescription: String {
        switch self {
        case .truncated: "ClientHello truncated"
        case .notHandshake: "not a handshake record"
        case .notClientHello: "not a ClientHello"
        case .lengthMismatch: "ClientHello length mismatch"
        case .malformed(let detail): "malformed ClientHello: \(detail)"
        }
    }
}

nonisolated extension AnywhereError.TLS.ECH {
    package var failureDescription: String {
        switch self {
        case .malformedConfigList: "ECH config list malformed"
        case .malformedConfig: "ECH config malformed"
        case .malformedInnerHello: "ECH inner hello malformed"
        case .noCompatibleConfig: "no compatible ECH config"
        case .noCompatibleCipherSuite: "no compatible ECH cipher suite"
        case .unsupportedKEM: "unsupported HPKE KEM"
        case .unsupportedKDF: "unsupported HPKE KDF"
        case .unsupportedAEAD: "unsupported HPKE AEAD"
        case .invalidPublicKey: "invalid ECH public key"
        case .hpkeSetupFailed: "HPKE sender setup failed"
        case .sealFailed: "HPKE seal failed"
        case .rejected(let retry):
            "ECH rejected by server" + (retry != nil ? " (retry configs provided)" : "")
        case .tls12Negotiated: "server negotiated TLS 1.2, so ECH did not apply"
        }
    }
}

nonisolated extension AnywhereError.TLS.Reality {
    package var failureDescription: String {
        switch self {
        case .invalidPublicKey: "invalid REALITY public key"
        case .authenticationFailed: "REALITY authentication failed"
        case .decryptionFailed: "REALITY decryption failed"
        }
    }
}

nonisolated extension AnywhereError.QUIC {
    package var failureDescription: String {
        switch self {
        case .connectionFailed(let detail): "connection failed: \(detail)"
        case .handshakeFailed(let detail): "handshake failed: \(detail)"
        case .streamFailed(let detail): "stream failed: \(detail)"
        case .streamReset(let code): "stream reset (application code \(code))"
        case .streamClosedWithError(let code): "stream closed (application code \(code))"
        case .datagramTooLarge(let limit): "datagram exceeds \(limit) bytes"
        case .datagramQueueFull: "datagram queue full"
        case .timedOut: "timed out"
        case .closed(let graceful): graceful ? "closed" : "closed unexpectedly"
        }
    }
}

nonisolated extension AnywhereError.Proxy {
    package var failureDescription: String {
        switch self {
        case .invalidConfiguration(let detail): "invalid configuration: \(detail)"
        case .notReady: "session not ready"
        case .handshakeFailed(let detail): "handshake failed: \(detail)"
        case .authenticationRequired: "authentication required"
        case .authenticationRejected(let status, let detail):
            "authentication rejected"
                + (status.map { " (status \($0))" } ?? "")
                + (detail.map { ": \($0)" } ?? "")
        case .tunnelRejected(let detail): "tunnel rejected: \(detail)"
        case .protocolViolation(let detail): "protocol violation: \(detail)"
        case .upgradeFailed(let detail): "upgrade failed: \(detail)"
        case .rpcFailed(let status, let method, let message):
            "RPC \(method) failed (status \(status))" + (message.map { ": \($0)" } ?? "")
        case .streamClosed: "stream closed"
        case .connectionClosed(let detail):
            "connection closed" + (detail.map { ": \($0)" } ?? "")
        case .webSocketClosed(let code, let reason): "closed by peer (code \(code)): \(reason)"
        case .streamReset(let code): "stream reset (code \(code))"
        case .goaway: "GOAWAY received"
        case .streamIDsExhausted: "stream IDs exhausted"
        case .flowRejected(let code): "flow rejected (code \(code))"
        case .openTimeout: "flow open timed out"
        case .unsupported(let feature): "unsupported: \(feature)"
        case .datagramTooLarge(let maxFrame, let headerSize):
            "destination too large for datagram (max frame \(maxFrame), header \(headerSize))"
        case .packetTooLarge: "packet exceeds datagram size limit"
        case .cipher(let f): f.failureDescription
        }
    }
}

nonisolated extension AnywhereError.Proxy.Cipher {
    package var failureDescription: String {
        switch self {
        case .unsupportedMethod(let name): "unsupported cipher method: \(name)"
        case .invalidKey: "invalid key material"
        case .encryptionFailed: "encryption failed"
        case .decryptionFailed: "decryption failed"
        case .staleTimestamp: "stale timestamp (possible replay)"
        case .replayedSalt: "repeated request salt (possible replay)"
        case .malformedHeader: "malformed cipher header"
        }
    }
}

nonisolated extension AnywhereError.Routing {
    package var failureDescription: String {
        switch self {
        case .rejectedByRule(let host): "rejected by routing rule: \(host)"
        case .dropped: "dropped by routing policy"
        case .payloadCorrupted(let issue): "routing payload corrupted (\(issue.label))"
        }
    }
}

nonisolated extension AnywhereError.BinaryPayload {
    package var label: String {
        switch self {
        case .badMagic: "bad magic"
        case .unsupportedVersion: "unsupported version"
        case .truncated: "truncated"
        case .malformed: "malformed"
        }
    }
}

nonisolated extension AnywhereError.MITM {
    package var failureDescription: String {
        switch self {
        case .notHTTP: "stream is not HTTP"
        case .responseTooLarge(let limit): "response exceeds \(limit) bytes"
        case .scriptBudgetExceeded(let limit): "script body budget exceeded (\(limit) bytes)"
        case .scriptStoreCapacityExceeded: "script store capacity exceeded"
        case .scriptStoreWriteFailed: "script store write failed"
        case .scriptMessageMalformed(let detail): "script bridge message malformed: \(detail)"
        case .invalidScriptRequest: "script request could not be serialized"
        case .upstreamHandshakeTimeout: "upstream TLS handshake timed out"
        case .requestHeadersTooLarge: "request headers too large"
        case .needsHTTP1Fallback: "origin requires HTTP/1 fallback"
        case .rewriteRulesCorrupted(let issue): "rewrite rules corrupted (\(issue.label))"
        case .profileServerBindFailed: "failed to start local profile server"
        }
    }
}

nonisolated extension AnywhereError.Certificate {
    package var failureDescription: String {
        switch self {
        case .keyGenerationFailed(let detail): "key generation failed: \(detail)"
        case .keychainWriteFailed(let status): "keychain write failed (OSStatus \(status))"
        case .keychainReadFailed(let status): "keychain read failed (OSStatus \(status))"
        case .missingCAComponents: "CA key or certificate missing"
        case .buildFailed(let underlying): "certificate build failed: \(AnywhereError.describe(underlying))"
        case .signingFailed(let detail): "signing failed: \(detail)"
        case .publicKeyExportFailed: "public key export failed"
        case .invalidPublicKey: "invalid public key"
        case .asn1ParseFailed(let detail): "ASN.1 parse failed: \(detail)"
        case .importFailed(let status): "certificate import failed (OSStatus \(status))"
        case .incorrectPassword: "incorrect certificate password"
        case .unusableAuthority(let detail): "certificate cannot be used as a certificate authority: \(detail)"
        case .privateKeyNotExportable: "private key cannot be exported"
        case .exportFailed(let status): "certificate export failed (status \(status))"
        }
    }
}

nonisolated extension AnywhereError.Store {
    package var failureDescription: String {
        switch self {
        case .loadFailed(let resource, let underlying):
            "failed to load \(resource.rawValue): \(AnywhereError.describe(underlying))"
        case .saveFailed(let resource, let underlying):
            "failed to save \(resource.rawValue): \(AnywhereError.describe(underlying))"
        case .missing(let resource): "\(resource.rawValue) not found"
        case .corrupted(let resource, let detail):
            "\(resource.rawValue) corrupted" + (detail.map { ": \($0)" } ?? "")
        case .syncFailed(let underlying): "sync failed: \(AnywhereError.describe(underlying))"
        }
    }
}

nonisolated extension AnywhereError.Parse {
    package var failureDescription: String {
        switch self {
        case .invalidURL(let string): "invalid URL: \(string)"
        case .proxyURI(let f): f.failureDescription
        case .ajson(let detail): "AJSON: \(detail)"
        case .yaml(let detail): "YAML: \(detail)"
        case .clashConfigMissingProxies: "missing 'proxies' key"
        }
    }
}

nonisolated extension AnywhereError.Parse.ProxyURI {
    package var failureDescription: String {
        switch self {
        case .unsupportedScheme(let scheme):
            "unsupported scheme" + (scheme.map { ": \($0)" } ?? "")
        case .missingFields: "required fields missing"
        case .invalidValue(let field, let value): "invalid \(field): \(value)"
        case .noPublicKeys: "no public keys"
        }
    }
}

nonisolated extension AnywhereError.Subscription {
    package var failureDescription: String {
        switch self {
        case .invalidURL:
            String(localized: "Invalid subscription URL.", bundle: .module)
        case .noConfigurations:
            String(localized: "No valid configurations found in subscription.", bundle: .module)
        case .fetchFailed(let underlying):
            String(localized: "Network error: \(underlying.localizedDescription)", bundle: .module)
        }
    }
}

nonisolated extension AnywhereError.Tunnel {
    package var failureDescription: String {
        switch self {
        case .invalidConfiguration: "invalid or missing configuration"
        case .settingsApplyFailed(let underlying):
            "failed to apply tunnel settings: \(AnywhereError.describe(underlying))"
        case .ipcFailed(let underlying):
            "provider message failed: \(AnywhereError.describe(underlying))"
        case .sessionUnavailable: "tunnel session unavailable"
        }
    }
}

nonisolated extension AnywhereError.Diagnostics {
    package var failureDescription: String {
        switch self {
        case .latencyProbeFailed(let status): "latency probe returned unexpected status: \(status)"
        }
    }
}

// MARK: - Classification

nonisolated extension AnywhereError {
    package var isPeerClose: Bool {
        switch self {
        case .transport(.posix(_, errno: EPIPE)),
             .transport(.posix(_, errno: ECONNRESET)),
             .quic(.closed(graceful: true)),
             .proxy(_, .streamClosed), .proxy(_, .connectionClosed), .proxy(_, .goaway),
             .proxy(_, .webSocketClosed(code: 1000, reason: _)):
            true
        default:
            false
        }
    }

    package var posixErrno: Int32? {
        if case .transport(.posix(_, let errno)) = self { errno } else { nil }
    }

    package var underlyingError: (any Error)? {
        switch self {
        case .certificate(.buildFailed(let error)),
             .store(.loadFailed(_, let error)), .store(.saveFailed(_, let error)), .store(.syncFailed(let error)),
             .subscription(.fetchFailed(let error)),
             .tunnel(.settingsApplyFailed(let error)), .tunnel(.ipcFailed(let error)):
            error
        default:
            nil
        }
    }
    package var logLevel: AnywhereLogger.Level? {
        switch self {
        case .transport(.posix(_, errno: EPIPE)),
             .transport(.terminated),
             .quic(.closed(graceful: true)),
             .tls(.helloRetryRequest),
             .mitm(.needsHTTP1Fallback),
             .routing(.dropped),
             .routing(.rejectedByRule):
            nil
        default:
            .error
        }
    }
}

// MARK: - Interop

nonisolated extension AnywhereError {
    package static func root(of error: any Error) -> AnywhereError? {
        ((error as? TracedError)?.root ?? error) as? AnywhereError
    }

    package static func describe(_ error: any Error) -> String {
        switch error {
        case let error as AnywhereError: error.conciseDescription
        case let error as TracedError: error.chainDescription
        case is CancellationError: "cancelled"
        default: error.localizedDescription
        }
    }
    package static func logDescription(_ error: any Error) -> String {
        switch error {
        case let error as AnywhereError: error.errorDescription ?? error.conciseDescription
        default: describe(error)
        }
    }

    package static func logLevel(of error: any Error) -> AnywhereLogger.Level? {
        switch error {
        case let error as AnywhereError: error.logLevel
        case let error as TracedError: logLevel(of: error.root) ?? .error
        case is CancellationError: nil
        case let error as URLError where error.code == .cancelled: nil
        default: .error
        }
    }

    package static func isPeerClose(_ error: any Error) -> Bool {
        (error as? AnywhereError)?.isPeerClose ?? false
    }

    package static func isTermination(_ error: any Error) -> Bool {
        if error is CancellationError { return true }
        if case AnywhereError.transport(.terminated) = error { return true }
        return false
    }

    package static func isSignal(_ error: any Error) -> Bool {
        logLevel(of: error) == nil && !isPeerClose(error)
    }
}

// MARK: - AnywhereLogger Coordination

nonisolated extension AnywhereLogger {
    package func report(
        _ scope: LogScope,
        _ message: @autoclosure () -> String? = nil,
        subject: @autoclosure () -> String? = nil,
        error: any Error,
        atMost ceiling: Level = .error,
        request: UUID? = nil
    ) {
        guard let level = AnywhereError.logLevel(of: error) else { return }
        log(
            LogEvent(
                level: min(level, ceiling),
                scope: scope,
                subject: subject(),
                message: message(),
                cause: AnywhereError.cause(of: error, reportedIn: scope),
                request: request
            )
        )
    }
}

nonisolated extension AnywhereError {
    package static func cause(of error: any Error, reportedIn scope: LogScope) -> String {
        if let error = error as? AnywhereError, error.scope == scope {
            return error.conciseDescription
        }
        return logDescription(error)
    }
}
