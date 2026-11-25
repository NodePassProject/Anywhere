//
//  NowhereMorph.swift
//  Anywhere
//
//  Created by NodePassProject on 9/11/26.
//

import CryptoKit
import Foundation
import Security
import Synchronization

package nonisolated enum NowhereMorph {
    package static let nonceSize = 12
    package static let tcpPreludeSize = 64
    package static let udpPreludeSize = 12
    package static let byteLimit: UInt64 = (1 << 38) - 64
    private static let handshakeDeadline: Duration = .seconds(30)
    private static let maximumPreludeCounter: UInt64 = (1 << 48) - 1
    private static let tcpClientToServerLabel = "tcp c2s"
    private static let tcpServerToClientLabel = "tcp s2c"
    private static let udpClientToServerLabel = "udp c2s"
    private static let udpServerToClientLabel = "udp s2c"
    private static let tcpPreludeAuthLabel = "tcp prelude auth"
    private static let tcpPreludeMaskLabel = "tcp prelude mask"

    private struct PreludeState {
        var identity: Result<Data, Error>?
        var counter: UInt64 = 0
    }

    private static let preludeState = Mutex(PreludeState(identity: nil, counter: 0))

    package struct Keys: Hashable, Sendable {
        package let tcpClientToServer: Data
        package let tcpServerToClient: Data
        package let udpClientToServer: Data
        package let udpServerToClient: Data
        package let tcpPreludeAuth: Data
        package let tcpPreludeMask: Data
    }

    package static func deriveKeys(sharedKey: String) -> Keys {
        let root = Data(HMAC<SHA256>.authenticationCode(
            for: Data(sharedKey.utf8),
            using: SymmetricKey(data: Data("nowhere/nw3/morph".utf8))
        ))
        func derive(_ label: String) -> Data {
            var input = Data(label.utf8)
            input.append(0x01)
            return Data(HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: root)))
        }
        return Keys(
            tcpClientToServer: derive(tcpClientToServerLabel),
            tcpServerToClient: derive(tcpServerToClientLabel),
            udpClientToServer: derive(udpClientToServerLabel),
            udpServerToClient: derive(udpServerToClientLabel),
            tcpPreludeAuth: derive(tcpPreludeAuthLabel),
            tcpPreludeMask: derive(tcpPreludeMaskLabel)
        )
    }

    package static func makePrelude(policy: NowhereMorphPrelude, network: NowhereNetwork) throws -> Data {
        let count = network == .tcp ? tcpPreludeSize : udpPreludeSize
        var prelude = try NowhereMorphNonceGenerator.secureRandomBytes(count: count)
        guard prelude.count == count else {
            throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Failed to generate Morph prelude"))
        }
        switch policy {
        case .fade:
            let a: Int
            let b: Int
            switch network {
            case .tcp:
                let boundaries = try NowhereMorphNonceGenerator.secureRandomBytes(count: 2)
                a = 8 + Int(try sampleBelow(boundaries[0], upper: 5))
                b = 16 + Int(try sampleBelow(boundaries[1], upper: 17))
            case .udp:
                a = 2
                b = 10
            }
            try prelude.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
                for index in 0..<a {
                    bytes[index] = 0x20 + (try sampleBelow(bytes[index], upper: 95))
                }
                for index in a..<b {
                    bytes[index] &= 0x7f
                }
            }
        case .full8:
            break
        case .low7:
            prelude.withUnsafeMutableBytes { bytes in
                for index in bytes.indices {
                    bytes[index] &= 0x7f
                }
            }
        }
        return prelude
    }

    private static func sampleBelow(_ initial: UInt8, upper: UInt8) throws -> UInt8 {
        let limit = 256 - 256 % Int(upper)
        var byte = initial
        while Int(byte) >= limit {
            byte = try NowhereMorphNonceGenerator.secureRandomBytes(count: 1)[0]
        }
        return byte % upper
    }

    package static func authenticatePrelude(_ prelude: inout Data, nonce: Data, keys: Keys) throws {
        let (identity, counter) = try preludeState.withLock { state in
            if state.identity == nil {
                state.identity = Result {
                    try NowhereMorphNonceGenerator.secureRandomBytes(count: 8)
                }
            }
            let identity = try state.identity!.get()
            guard state.counter < maximumPreludeCounter else {
                throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Morph prelude counter exhausted"))
            }
            state.counter += 1
            return (identity, state.counter)
        }
        var input = nonce
        input.append(contentsOf: prelude.prefix(32))
        var highBits = [UInt8](repeating: 0, count: 4)
        for index in 0..<32 {
            highBits[index / 8] |= (prelude[prelude.startIndex + 32 + index] >> 7) << (7 - index % 8)
        }
        input.append(contentsOf: highBits)
        input.append(identity)
        for byte in (0..<6).reversed() {
            input.append(UInt8(truncatingIfNeeded: counter >> (byte * 8)))
        }
        let tag = HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: keys.tcpPreludeAuth))
        let mask = HMAC<SHA256>.authenticationCode(for: input.prefix(48), using: SymmetricKey(data: keys.tcpPreludeMask))
        var payload = Data(input.suffix(14))
        payload.append(contentsOf: tag.prefix(14))
        let masked = zip(payload, mask).map { $0 ^ $1 }
        prelude.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
            var accumulator: UInt16 = 0
            var bits = 0
            var index = 32
            for byte in masked {
                accumulator = (accumulator << 8) | UInt16(byte)
                bits += 8
                while bits >= 7 {
                    bits -= 7
                    bytes[index] = (bytes[index] & 0x80) | UInt8((accumulator >> bits) & 0x7f)
                    index += 1
                }
            }
        }
    }

    package static func connectTLS(
        client: TLSClient,
        base: any ByteTransport,
        keys: Keys,
        cipher: NowhereMorphCipher,
        grade: NowhereMorphGrade,
        prelude: NowhereMorphPrelude
    ) async throws -> TLSRecordConnection {
        do {
            return try await withTaskCancellationHandler {
                try Task.checkCancellation()
                let record = try await withDialDeadline(handshakeDeadline, onExpiry: {
                    base.cancel()
                    client.cancel()
                }, error: {
                    AnywhereError.tls(.handshakeFailed(detail: "Morph bootstrap or TLS handshake timed out"))
                }, discardingLateResult: { record in
                    record.cancel()
                }, operation: {
                    let transport = try await NowhereMorphTCPTransport.bootstrap(
                        inner: base,
                        keys: keys,
                        cipher: cipher,
                        grade: grade,
                        prelude: prelude
                    )
                    return try await client.connect(transport: transport)
                })
                guard !Task.isCancelled else {
                    record.cancel()
                    throw CancellationError()
                }
                return record
            } onCancel: {
                base.cancel()
                client.cancel()
            }
        } catch {
            base.cancel()
            client.cancel()
            throw error
        }
    }

    package static func apply(_ input: Data, key: Data, nonce: Data, offset: UInt64) throws -> Data {
        try validate(count: input.count, keyCount: key.count, nonceCount: nonce.count, offset: offset)
        if input.isEmpty { return Data() }
        var output = Data(count: input.count)
        output.withUnsafeMutableBytes { destination in
            input.withUnsafeBytes { source in
                key.withUnsafeBytes { keyBytes in
                    nonce.withUnsafeBytes { nonceBytes in
                        NowhereMorphCrypto.xor(
                            destination: destination,
                            input: source,
                            key: keyBytes,
                            nonce: nonceBytes,
                            offset: offset
                        )
                    }
                }
            }
        }
        return output
    }

    package static func apply(
        _ input: UnsafeRawBufferPointer,
        into output: UnsafeMutableRawBufferPointer,
        key: UnsafeRawBufferPointer,
        nonce: UnsafeRawBufferPointer,
        offset: UInt64
    ) throws {
        try validate(count: input.count, keyCount: key.count, nonceCount: nonce.count, offset: offset)
        guard output.count == input.count else {
            throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Morph buffer size mismatch"))
        }
        NowhereMorphCrypto.xor(destination: output, input: input, key: key, nonce: nonce, offset: offset)
    }

    private static func validate(count: Int, keyCount: Int, nonceCount: Int, offset: UInt64) throws {
        guard keyCount == 32, nonceCount == nonceSize,
              offset <= byteLimit, UInt64(count) <= byteLimit - offset else {
            throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Morph stream limit exceeded"))
        }
    }
}

package nonisolated final class NowhereMorphNonceGenerator: Sendable {
    package typealias RandomBytes = @Sendable (Int) throws -> Data

    private struct State {
        var key: Data
        var nonce: Data
        var offset: UInt64
    }

    private let state: Mutex<State>
    private let randomBytes: RandomBytes
    private let reseedByteLimit: UInt64

    package init(
        randomBytes: @escaping RandomBytes = NowhereMorphNonceGenerator.secureRandomBytes,
        reseedByteLimit: UInt64 = NowhereMorph.byteLimit
    ) throws {
        guard reseedByteLimit >= UInt64(NowhereMorph.nonceSize) else {
            throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Invalid Morph nonce limit"))
        }
        self.randomBytes = randomBytes
        self.reseedByteLimit = reseedByteLimit
        state = Mutex(try Self.makeState(randomBytes: randomBytes))
    }

    package func next(into nonce: UnsafeMutableRawBufferPointer) throws {
        try state.withLock { state in
            if state.offset > reseedByteLimit - UInt64(NowhereMorph.nonceSize) {
                state = try Self.makeState(randomBytes: randomBytes)
            }
            let offset = state.offset
            try withUnsafeTemporaryAllocation(byteCount: NowhereMorph.nonceSize, alignment: 4) { zero in
                zero.initializeMemory(as: UInt8.self, repeating: 0)
                try state.key.withUnsafeBytes { key in
                    try state.nonce.withUnsafeBytes { base in
                        try NowhereMorph.apply(UnsafeRawBufferPointer(zero), into: nonce, key: key, nonce: base, offset: offset)
                    }
                }
            }
            state.offset += UInt64(NowhereMorph.nonceSize)
        }
    }

    private static func makeState(randomBytes: RandomBytes) throws -> State {
        let seed = try randomBytes(44)
        guard seed.count == 44 else {
            throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Failed to seed Morph nonce generator"))
        }
        return State(key: Data(seed.prefix(32)), nonce: Data(seed.suffix(12)), offset: 0)
    }

    package static func secureRandomBytes(count: Int) throws -> Data {
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw AnywhereError.proxy(.nowhere, .connectionClosed(detail: "Failed to seed Morph nonce generator"))
        }
        return bytes
    }
}

package nonisolated final class NowhereMorphPacketObfuscator: QUICPreludeCapable {
    private struct FailureState {
        var failure: Error?
        var handler: (@Sendable (Error) -> Void)?
    }

    private let sendKey: Data
    private let receiveKey: Data
    private let cipher: NowhereMorphCipher
    private let grade: NowhereMorphGrade
    private let nonceGenerator: NowhereMorphNonceGenerator
    private let prelude: NowhereMorphPrelude
    private let failureState = Mutex(FailureState())

    package convenience init(sendKey: Data, receiveKey: Data, cipher: NowhereMorphCipher = .chacha, grade: NowhereMorphGrade = .full, prelude: NowhereMorphPrelude = .fade) throws {
        self.init(
            sendKey: sendKey,
            receiveKey: receiveKey,
            nonceGenerator: try NowhereMorphNonceGenerator(),
            cipher: cipher,
            grade: grade,
            prelude: prelude
        )
    }

    package init(
        sendKey: Data,
        receiveKey: Data,
        nonceGenerator: NowhereMorphNonceGenerator,
        cipher: NowhereMorphCipher = .chacha,
        grade: NowhereMorphGrade = .full,
        prelude: NowhereMorphPrelude = .fade
    ) {
        self.sendKey = sendKey
        self.receiveKey = receiveKey
        self.cipher = cipher
        self.grade = grade
        self.nonceGenerator = nonceGenerator
        self.prelude = prelude
    }

    package func makePrelude() throws -> Data {
        try NowhereMorph.makePrelude(policy: prelude, network: .udp)
    }

    package func setFailureHandler(_ handler: @escaping @Sendable (Error) -> Void) {
        let error: Error? = failureState.withLock { state in
            state.handler = handler
            return state.failure
        }
        if let error { handler(error) }
    }

    package func seal(_ packet: UnsafeRawBufferPointer) -> [Data] {
        var output = Data(count: NowhereMorph.nonceSize + packet.count)
        let sealed: Bool = output.withUnsafeMutableBytes { raw in
            let nonce = UnsafeMutableRawBufferPointer(rebasing: raw[..<NowhereMorph.nonceSize])
            let payload = UnsafeMutableRawBufferPointer(rebasing: raw[NowhereMorph.nonceSize...])
            do {
                try nonceGenerator.next(into: nonce)
                try sendKey.withUnsafeBytes { key in
                    try applyPacket(packet, into: payload, key: key, nonce: UnsafeRawBufferPointer(nonce), opening: false)
                }
                return true
            } catch {
                reportFailure(error)
                return false
            }
        }
        return sealed ? [output] : []
    }

    package func open(_ datagram: Data) -> Data? {
        let count = datagram.count - NowhereMorph.nonceSize
        guard count > 0 else { return nil }
        var output = Data(count: count)
        let opened: Bool = datagram.withUnsafeBytes { raw in
            output.withUnsafeMutableBytes { destination in
                receiveKey.withUnsafeBytes { key in
                    do {
                        try applyPacket(
                            UnsafeRawBufferPointer(rebasing: raw[NowhereMorph.nonceSize...]),
                            into: destination,
                            key: key,
                            nonce: UnsafeRawBufferPointer(rebasing: raw[..<NowhereMorph.nonceSize]),
                            opening: true
                        )
                        return true
                    } catch {
                        reportFailure(error)
                        return false
                    }
                }
            }
        }
        return opened ? output : nil
    }

    private func applyPacket(
        _ input: UnsafeRawBufferPointer, into output: UnsafeMutableRawBufferPointer,
        key: UnsafeRawBufferPointer, nonce: UnsafeRawBufferPointer, opening: Bool
    ) throws {
        let aes: NowhereMorphCrypto.AESCTR?
        if cipher == .aes {
            var counter = Data(nonce)
            counter.append(contentsOf: [0, 0, 0, 0])
            aes = try NowhereMorphCrypto.AESCTR(key: Data(key.prefix(16)), counter: counter)
        } else {
            aes = nil
        }
        func mask(_ range: Range<Int>) throws {
            let source = UnsafeRawBufferPointer(rebasing: input[range])
            let target = UnsafeMutableRawBufferPointer(rebasing: output[range])
            if let aes {
                try aes.seek(to: UInt64(range.lowerBound))
                try aes.apply(source, into: target)
            } else {
                try NowhereMorph.apply(source, into: target, key: key, nonce: nonce, offset: UInt64(range.lowerBound))
            }
        }
        if grade == .full || input.count <= 41 || (!opening && input[0] & 0x80 != 0) {
            try mask(0..<input.count)
            return
        }
        try mask(0..<25)
        if opening && output[0] & 0x80 != 0 {
            try mask(25..<input.count)
            return
        }
        let tail = input.count - 16
        UnsafeMutableRawBufferPointer(rebasing: output[25..<tail]).copyMemory(
            from: UnsafeRawBufferPointer(rebasing: input[25..<tail])
        )
        try mask(tail..<input.count)
    }

    private func reportFailure(_ error: Error) {
        let handler: (@Sendable (Error) -> Void)? = failureState.withLock { state in
            guard state.failure == nil else { return nil }
            state.failure = error
            return state.handler
        }
        handler?(error)
    }
}

private nonisolated struct NowhereMorphRecordState {
    private var header: UInt64 = 0
    private var headerLength = 0
    private var payloadLeft = 0
    private var skipPayload = false

    mutating func apply(
        _ data: Data, key: Data, nonce: Data, aes: NowhereMorphCrypto.AESCTR?, offset: UInt64, opening: Bool
    ) throws -> Data {
        let limit = aes == nil ? NowhereMorph.byteLimit : NowhereMorphCrypto.AESCTR.byteLimit
        guard offset <= limit, UInt64(data.count) <= limit - offset else {
            throw AnywhereError.proxy(.nowhere, .protocolViolation(detail: "Morph stream limit exceeded"))
        }
        var result = Data(count: data.count)
        try key.withUnsafeBytes { keyBytes in
            try nonce.withUnsafeBytes { nonceBytes in
                try data.withUnsafeBytes { (input: UnsafeRawBufferPointer) in
                    try result.withUnsafeMutableBytes { (output: UnsafeMutableRawBufferPointer) in
                        var cursor = 0
                        while cursor < input.count {
                            let isHeader = payloadLeft == 0
                            let length = min(input.count - cursor, isHeader ? 5 - headerLength : payloadLeft)
                            let range = cursor..<(cursor + length)
                            let source = UnsafeRawBufferPointer(rebasing: input[range])
                            let target = UnsafeMutableRawBufferPointer(rebasing: output[range])
                            let position = offset + UInt64(cursor)
                            if !isHeader && skipPayload {
                                target.copyMemory(from: source)
                            } else if let aes {
                                try aes.seek(to: position)
                                try aes.apply(source, into: target)
                            } else {
                                try NowhereMorph.apply(source, into: target, key: keyBytes, nonce: nonceBytes, offset: position)
                            }
                            if isHeader {
                                let plain = opening ? UnsafeRawBufferPointer(target) : source
                                for byte in plain { header = (header << 8) | UInt64(byte) }
                                headerLength += length
                                if headerLength == 5 {
                                    payloadLeft = Int(header & 0xffff)
                                    skipPayload = header >> 16 == 0x170303 && payloadLeft <= 18432
                                    header = 0
                                    headerLength = 0
                                }
                            } else {
                                payloadLeft -= length
                            }
                            cursor += length
                        }
                    }
                }
            }
        }
        return result
    }
}

package nonisolated final class NowhereMorphTCPTransport: ByteTransport, Sendable {
    private struct State {
        let nonce: Data
        var sendOffset: UInt64 = 0
        var receiveOffset: UInt64 = 0
        var sendRecord: NowhereMorphRecordState?
        var receiveRecord: NowhereMorphRecordState?
        var sendAES: NowhereMorphCrypto.AESCTR?
        var receiveAES: NowhereMorphCrypto.AESCTR?
    }

    private let inner: any ByteTransport
    private let clientToServerKey: Data
    private let serverToClientKey: Data
    private let state: Mutex<State>

    private init(inner: any ByteTransport, keys: NowhereMorph.Keys, nonce: Data, cipher: NowhereMorphCipher, grade: NowhereMorphGrade) throws {
        guard nonce.count == NowhereMorph.nonceSize else {
            throw AnywhereError.proxy(.nowhere, .protocolViolation(detail: "Invalid Morph nonce"))
        }
        self.inner = inner
        clientToServerKey = keys.tcpClientToServer
        serverToClientKey = keys.tcpServerToClient
        var initial = State(nonce: nonce)
        if grade == .core {
            initial.sendRecord = NowhereMorphRecordState()
            initial.receiveRecord = NowhereMorphRecordState()
        }
        if cipher == .aes {
            initial.sendAES = try NowhereMorphCrypto.AESCTR(tcpKey: clientToServerKey, nonce: nonce)
            initial.receiveAES = try NowhereMorphCrypto.AESCTR(tcpKey: serverToClientKey, nonce: nonce)
        }
        state = Mutex(initial)
    }

    package static func bootstrap(
        inner: any ByteTransport,
        keys: NowhereMorph.Keys,
        cipher: NowhereMorphCipher = .chacha,
        grade: NowhereMorphGrade = .full,

        prelude policy: NowhereMorphPrelude
    ) async throws -> NowhereMorphTCPTransport {
        do {
            var prelude = try NowhereMorph.makePrelude(policy: policy, network: .tcp)
            let nonce = try NowhereMorphNonceGenerator.secureRandomBytes(
                count: NowhereMorph.nonceSize
            )
            let transport = try NowhereMorphTCPTransport(inner: inner, keys: keys, nonce: nonce, cipher: cipher, grade: grade)
            try Task.checkCancellation()
            try NowhereMorph.authenticatePrelude(&prelude, nonce: nonce, keys: keys)
            try await inner.send(prelude)
            try await inner.send(nonce)
            return transport
        } catch {
            inner.cancel()
            throw error
        }
    }

    package var isReady: Bool { inner.isReady }

    package func send(_ data: Data) async throws {
        do {
            let wire = try state.withLock { state -> Data in
                return try apply(
                    data, aes: state.sendAES,
                    key: clientToServerKey,
                    nonce: state.nonce,
                    offset: &state.sendOffset, record: &state.sendRecord, opening: false
                )
            }
            try await inner.send(wire)
        } catch {
            inner.cancel()
            throw error
        }
    }

    package func receive() async throws -> TransportChunk {
        do {
            switch try await inner.receive() {
            case .end:
                return .end
            case .bytes(let data):
                return try state.withLock { state in
                    let plaintext = try apply(
                        data, aes: state.receiveAES,
                        key: serverToClientKey,
                        nonce: state.nonce,
                        offset: &state.receiveOffset, record: &state.receiveRecord, opening: true
                    )
                    return .bytes(plaintext)
                }
            }
        } catch {
            inner.cancel()
            throw error
        }
    }

    private func apply(
        _ data: Data, aes: NowhereMorphCrypto.AESCTR?, key: Data, nonce: Data, offset: inout UInt64,
        record: inout NowhereMorphRecordState?, opening: Bool
    ) throws -> Data {
        let result: Data
        if let transformed = try record?.apply(data, key: key, nonce: nonce, aes: aes, offset: offset, opening: opening) {
            result = transformed
        } else if let aes {
            return try aes.apply(data)
        } else {
            result = try NowhereMorph.apply(data, key: key, nonce: nonce, offset: offset)
        }
        offset += UInt64(data.count)
        return result
    }

    package func cancel() {
        inner.cancel()
    }
}
