//
//  TsudokuSession.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import Foundation
import CryptoKit

// MARK: - SHAKE256

nonisolated func tsudokuSHAKE256(_ input: Data, count: Int) -> Data {
    let rate = 136
    var state = [UInt64](repeating: 0, count: 25)
    var block = [UInt8](input)
    block.append(0x1F)
    block.append(contentsOf: repeatElement(0, count: (rate - block.count % rate) % rate))
    block[block.count - 1] |= 0x80
    for start in stride(from: 0, to: block.count, by: rate) {
        for i in 0..<rate / 8 {
            var lane: UInt64 = 0
            for b in 0..<8 { lane |= UInt64(block[start + 8 * i + b]) << (8 * b) }
            state[i] ^= lane
        }
        tsudokuKeccakF(&state)
    }
    var out = Data(capacity: count)
    while true {
        for i in 0..<rate {
            if out.count == count { return out }
            out.append(UInt8(truncatingIfNeeded: state[i / 8] >> (8 * (i % 8))))
        }
        tsudokuKeccakF(&state)
    }
}

nonisolated private let keccakRounds: [UInt64] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
nonisolated private let keccakRotations = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
nonisolated private let keccakLanes = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]

nonisolated private func tsudokuKeccakF(_ s: inout [UInt64]) {
    func rotl(_ x: UInt64, _ n: Int) -> UInt64 { (x &<< n) | (x &>> (64 - n)) }
    var c = [UInt64](repeating: 0, count: 5)
    for rc in keccakRounds {
        for i in 0..<5 { c[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20] }
        for i in 0..<5 {
            let d = c[(i + 4) % 5] ^ rotl(c[(i + 1) % 5], 1)
            for j in stride(from: i, to: 25, by: 5) { s[j] ^= d }
        }
        var t = s[1]
        for i in 0..<24 {
            let j = keccakLanes[i]
            (s[j], t) = (rotl(t, keccakRotations[i]), s[j])
        }
        for j in stride(from: 0, to: 25, by: 5) {
            for i in 0..<5 { c[i] = s[j + i] }
            for i in 0..<5 { s[j + i] ^= ~c[(i + 1) % 5] & c[(i + 2) % 5] }
        }
        s[0] ^= rc
    }
}

nonisolated func tsudokuXOR(_ k: SymmetricKey, _ label: String, _ b: inout Data) {
    let stream = tsudokuSHAKE256(Data(label.utf8) + k.withUnsafeBytes { Data($0) }, count: b.count)
    for i in 0..<b.count { b[b.startIndex + i] ^= stream[i] }
}

nonisolated func tsudokuEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    return zip(a, b).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
}

// MARK: - Transcript

nonisolated struct TsudokuTranscript {
    private var h: Data
    private var ck: Data

    init(serverKey: Data) {
        h = Data(SHA256.hash(data: Data("tsudoku/1".utf8) + serverKey))
        ck = h
    }

    mutating func absorb(_ b: Data) {
        var hash = SHA256()
        hash.update(data: h)
        hash.update(data: b)
        h = Data(hash.finalize())
    }

    mutating func mix(_ dh: Data) -> SymmetricKey {
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: dh), salt: ck)
        ck = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("ck".utf8), outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
        return HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("k".utf8), outputByteCount: 32)
    }

    func key(_ label: String) -> Data {
        HKDF<SHA256>.expand(pseudoRandomKey: ck, info: Data(label.utf8), outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
    }

    func tag(_ k: SymmetricKey, _ b: Data) -> Data {
        var mac = HMAC<SHA256>(key: k)
        mac.update(data: h)
        mac.update(data: b)
        return Data(mac.finalize()).prefix(16)
    }
}

// MARK: - Client

nonisolated final class TsudokuClient: Sendable {
    let serverKey: Data
    let rate: Double
    fileprivate let privateKey: Data
    private let uid: Data
    private let ss: Data
    private let up: TsudokuASCII
    fileprivate let down: TsudokuASCII

    init(serverKey: String, privateKey: String, paddingRate: Double) throws {
        guard let s = Data(tsudokuBase64URL: serverKey), s.count == 32,
              let p = Data(tsudokuBase64URL: privateKey), p.count == 32,
              let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: p) else {
            throw TsudokuError.key
        }
        self.serverKey = s
        rate = min(max(paddingRate, 0), 1)
        self.privateKey = p
        uid = Data(SHA256.hash(data: p).prefix(8))
        ss = try tsudokuDH(priv, s)
        up = TsudokuASCII(key: s, label: "tsudoku ascii up", rate: rate)
        down = TsudokuASCII(key: s, label: "tsudoku ascii down", rate: rate)
    }

    func hello(maxPad: Int) throws -> TsudokuHello {
        let e = Curve25519.KeyAgreement.PrivateKey()
        let ephemeral = e.publicKey.rawRepresentation
        var t = TsudokuTranscript(serverKey: serverKey)
        t.absorb(ephemeral)
        var k = t.mix(try tsudokuDH(e, serverKey))

        let n = Int(UInt8.random(in: 0...255)) % (maxPad + 1)
        var body = Data(count: 10 + n)
        body.withUnsafeMutableBytes {
            $0.storeBytes(of: UInt64(Date().timeIntervalSince1970 * 1000).bigEndian, as: UInt64.self)
            $0[9] = UInt8(n)
        }
        var head = uid
        head.append(UInt8(body.count >> 8))
        head.append(UInt8(body.count & 0xff))
        tsudokuXOR(k, "head", &head)
        t.absorb(head)
        k = t.mix(ss)
        tsudokuXOR(k, "body", &body)
        let tag = t.tag(k, body)
        t.absorb(body + tag)

        return TsudokuHello(
            message: up.encode(ephemeral + head + body + tag),
            c2s: t.key("c2s"),
            finisher: TsudokuFinisher(client: self, ephemeral: e, transcript: t)
        )
    }
}

nonisolated private func tsudokuDH(_ k: Curve25519.KeyAgreement.PrivateKey, _ p: Data) throws -> Data {
    let s = try k.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: p)).withUnsafeBytes { Data($0) }
    guard s.contains(where: { $0 != 0 }) else { throw TsudokuError.handshake }
    return s
}

nonisolated struct TsudokuHello {
    let message: Data
    let c2s: Data
    let finisher: TsudokuFinisher
}

nonisolated struct TsudokuKeysOut {
    let s2c: Data
    let export: Data
    let rest: Data
}

nonisolated struct TsudokuFinisher {
    private let client: TsudokuClient
    private let ephemeral: Curve25519.KeyAgreement.PrivateKey
    private var t: TsudokuTranscript
    private var decoder: TsudokuASCII.Decoder
    private var plain = Data()
    private var k: SymmetricKey?
    private var bodyLength = 0

    fileprivate init(client: TsudokuClient, ephemeral: Curve25519.KeyAgreement.PrivateKey, transcript: TsudokuTranscript) {
        self.client = client
        self.ephemeral = ephemeral
        t = transcript
        decoder = TsudokuASCII.Decoder(client.down)
    }

    mutating func feed(_ raw: Data) throws -> TsudokuKeysOut? {
        try raw.withUnsafeBytes { src in
            var used = 0
            if k == nil {
                used = try decoder.decode(src, into: &plain, want: 34)
                guard plain.count == 34 else { return nil }
                let f = Data(plain.prefix(32))
                t.absorb(f)
                _ = t.mix(try tsudokuDH(ephemeral, f))
                let key = t.mix(try tsudokuDH(.init(rawRepresentation: client.privateKey), f))
                var head = Data(plain.suffix(2))
                t.absorb(head)
                tsudokuXOR(key, "head", &head)
                bodyLength = Int(head[0]) << 8 | Int(head[1])
                guard bodyLength <= 1024 else { throw TsudokuError.handshake }
                k = key
                plain = Data()
            }
            used += try decoder.decode(UnsafeRawBufferPointer(rebasing: src[used...]), into: &plain, want: bodyLength + 16)
            guard plain.count == bodyLength + 16, let k else { return nil }
            guard tsudokuEqual(t.tag(k, plain.prefix(bodyLength)), plain.suffix(16)) else {
                throw TsudokuError.handshake
            }
            t.absorb(plain)
            return TsudokuKeysOut(s2c: t.key("s2c"), export: t.key("export"), rest: Data(src[used...]))
        }
    }
}

// MARK: - Session stream

nonisolated final class TsudokuConn: @unchecked Sendable {
    let transport: ProxyConnection
    private let c2s: Data
    private let encoder: TsudokuPackedEncoder
    private var hello: Data?
    private var finisher: TsudokuFinisher?
    private var decoder: TsudokuPackedDecoder?
    private var carry = Data()
    private let onClose: (@Sendable () -> Void)?

    init(client: TsudokuClient, transport: ProxyConnection, onClose: (@Sendable () -> Void)? = nil) throws {
        let h = try client.hello(maxPad: 255)
        self.transport = transport
        self.onClose = onClose
        c2s = h.c2s
        encoder = TsudokuPackedEncoder(keys: TsudokuKeys(up: h.c2s, down: Data()), direction: .up, rate: client.rate)
        hello = h.message
        finisher = h.finisher
    }

    func write(_ data: Data) async throws {
        var start = data.startIndex
        repeat {
            let end = min(start + 32 << 10, data.endIndex)
            var out = hello ?? Data()
            hello = nil
            let base = out.count
            out.count = base + encoder.capacity(for: end - start)
            let n = data[start..<end].withUnsafeBytes { src in
                out.withUnsafeMutableBytes { encoder.encode(src, into: $0.baseAddress! + base) }
            }
            out.count = base + n
            if !out.isEmpty { try await transport.sendRaw(out) }
            start = end
        } while start < data.endIndex
    }

    func read() async throws -> Data {
        if finisher != nil { try await finish() }
        while true {
            var buf: Data
            if carry.count >= 5 {
                buf = carry
            } else {
                guard let raw = try await transport.receiveRaw(), !raw.isEmpty else { throw TsudokuError.closed }
                buf = carry.isEmpty ? raw : carry + raw
            }
            let whole = buf.count / 5 * 5
            carry = whole < buf.count ? Data(buf[(buf.startIndex + whole)...]) : Data()
            guard whole > 0, let decoder else { continue }
            let n = buf.withUnsafeMutableBytes { decoder.decode($0.baseAddress!, groups: whole / 5) }
            if n > 0 { return buf.prefix(n) }
        }
    }

    private func finish() async throws {
        while var f = finisher {
            guard let raw = try await transport.receiveRaw(), !raw.isEmpty else { throw TsudokuError.closed }
            if let keys = try f.feed(raw) {
                decoder = TsudokuPackedDecoder(keys: TsudokuKeys(up: c2s, down: keys.s2c), direction: .down)
                carry = keys.rest
                finisher = nil
            } else {
                finisher = f
            }
        }
    }

    func close() {
        transport.cancel()
        onClose?()
    }
}
