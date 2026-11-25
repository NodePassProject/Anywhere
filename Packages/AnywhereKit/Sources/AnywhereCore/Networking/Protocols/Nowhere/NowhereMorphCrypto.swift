//
//  NowhereMorphCrypto.swift
//  Anywhere
//
//  Created by NodePassProject on 10/5/26.
//

import CommonCrypto
import CryptoKit
import Foundation

package nonisolated enum NowhereMorphCrypto {
    private typealias Narrow = SIMD4<UInt32>
    private typealias Wide = SIMD16<UInt32>

    private static let blockSize = 64
    private static let narrowSize = blockSize * 4
    private static let wideSize = blockSize * 16

    package static func xor(
        destination: UnsafeMutableRawBufferPointer,
        input: UnsafeRawBufferPointer,
        key: UnsafeRawBufferPointer,
        nonce: UnsafeRawBufferPointer,
        offset: UInt64
    ) {
        precondition(destination.count == input.count && key.count == 32 && nonce.count == 12)
        guard let source = input.baseAddress, let target = destination.baseAddress else { return }
        withUnsafeTemporaryAllocation(of: UInt32.self, capacity: 16) { words in
            words[0] = 0x6170_7865
            words[1] = 0x3320_646e
            words[2] = 0x7962_2d32
            words[3] = 0x6b20_6574
            for index in 0..<8 {
                words[4 + index] = loadWord(key, at: index * 4)
            }
            words[12] = 0
            for index in 0..<3 {
                words[13 + index] = loadWord(nonce, at: index * 4)
            }
            let initial = UnsafePointer(words.baseAddress!)
            let total = input.count
            var consumed = 0
            let skip = Int(offset % UInt64(blockSize))
            if skip != 0 {
                consumed = min(total, narrowSize - skip)
                partial(initial, counter: counter(at: offset), skip: skip, count: consumed, source: source, target: target)
            }
            while total - consumed >= wideSize {
                wide(initial, counter: counter(at: offset + UInt64(consumed)), source: source + consumed, target: target + consumed)
                consumed += wideSize
            }
            while total - consumed >= narrowSize {
                narrow(initial, counter: counter(at: offset + UInt64(consumed)), source: source + consumed, target: target + consumed)
                consumed += narrowSize
            }
            if consumed < total {
                partial(
                    initial,
                    counter: counter(at: offset + UInt64(consumed)),
                    skip: 0,
                    count: total - consumed,
                    source: source + consumed,
                    target: target + consumed
                )
            }
        }
    }

    @inline(__always)
    private static func counter(at position: UInt64) -> UInt32 {
        UInt32(truncatingIfNeeded: position / UInt64(blockSize))
    }

    private static func partial(
        _ initial: UnsafePointer<UInt32>,
        counter: UInt32,
        skip: Int,
        count: Int,
        source: UnsafeRawPointer,
        target: UnsafeMutableRawPointer
    ) {
        withUnsafeTemporaryAllocation(byteCount: narrowSize * 2, alignment: 16) { scratch in
            let padded = scratch.baseAddress!
            let masked = padded + narrowSize
            padded.initializeMemory(as: UInt8.self, repeating: 0, count: narrowSize)
            (padded + skip).copyMemory(from: source, byteCount: count)
            narrow(initial, counter: counter, source: UnsafeRawPointer(padded), target: masked)
            target.copyMemory(from: masked + skip, byteCount: count)
        }
    }

    @inline(__always)
    private static func wide(
        _ initial: UnsafePointer<UInt32>,
        counter: UInt32,
        source: UnsafeRawPointer,
        target: UnsafeMutableRawPointer
    ) {
        let i0 = Wide(repeating: initial[0]), i1 = Wide(repeating: initial[1])
        let i2 = Wide(repeating: initial[2]), i3 = Wide(repeating: initial[3])
        let i4 = Wide(repeating: initial[4]), i5 = Wide(repeating: initial[5])
        let i6 = Wide(repeating: initial[6]), i7 = Wide(repeating: initial[7])
        let i8 = Wide(repeating: initial[8]), i9 = Wide(repeating: initial[9])
        let i10 = Wide(repeating: initial[10]), i11 = Wide(repeating: initial[11])
        let i12 = Wide(repeating: counter) &+ Wide(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
        let i13 = Wide(repeating: initial[13]), i14 = Wide(repeating: initial[14])
        let i15 = Wide(repeating: initial[15])
        var x0 = i0, x1 = i1, x2 = i2, x3 = i3
        var x4 = i4, x5 = i5, x6 = i6, x7 = i7
        var x8 = i8, x9 = i9, x10 = i10, x11 = i11
        var x12 = i12, x13 = i13, x14 = i14, x15 = i15
        for _ in 0..<10 {
            quarterRound(&x0, &x4, &x8, &x12)
            quarterRound(&x1, &x5, &x9, &x13)
            quarterRound(&x2, &x6, &x10, &x14)
            quarterRound(&x3, &x7, &x11, &x15)
            quarterRound(&x0, &x5, &x10, &x15)
            quarterRound(&x1, &x6, &x11, &x12)
            quarterRound(&x2, &x7, &x8, &x13)
            quarterRound(&x3, &x4, &x9, &x14)
        }
        x0 &+= i0; x1 &+= i1; x2 &+= i2; x3 &+= i3
        x4 &+= i4; x5 &+= i5; x6 &+= i6; x7 &+= i7
        x8 &+= i8; x9 &+= i9; x10 &+= i10; x11 &+= i11
        x12 &+= i12; x13 &+= i13; x14 &+= i14; x15 &+= i15
        for index in 0..<4 {
            let quarterSource = source + index * narrowSize
            let quarterTarget = target + index * narrowSize
            transpose(quarter(x0, index), quarter(x1, index), quarter(x2, index), quarter(x3, index), word: 0, source: quarterSource, target: quarterTarget)
            transpose(quarter(x4, index), quarter(x5, index), quarter(x6, index), quarter(x7, index), word: 4, source: quarterSource, target: quarterTarget)
            transpose(quarter(x8, index), quarter(x9, index), quarter(x10, index), quarter(x11, index), word: 8, source: quarterSource, target: quarterTarget)
            transpose(quarter(x12, index), quarter(x13, index), quarter(x14, index), quarter(x15, index), word: 12, source: quarterSource, target: quarterTarget)
        }
    }

    @inline(__always)
    private static func quarter(_ value: Wide, _ index: Int) -> Narrow {
        let quarters = unsafeBitCast(value, to: (Narrow, Narrow, Narrow, Narrow).self)
        switch index {
        case 0: return quarters.0
        case 1: return quarters.1
        case 2: return quarters.2
        default: return quarters.3
        }
    }

    @inline(__always)
    private static func narrow(
        _ initial: UnsafePointer<UInt32>,
        counter: UInt32,
        source: UnsafeRawPointer,
        target: UnsafeMutableRawPointer
    ) {
        let i0 = Narrow(repeating: initial[0]), i1 = Narrow(repeating: initial[1])
        let i2 = Narrow(repeating: initial[2]), i3 = Narrow(repeating: initial[3])
        let i4 = Narrow(repeating: initial[4]), i5 = Narrow(repeating: initial[5])
        let i6 = Narrow(repeating: initial[6]), i7 = Narrow(repeating: initial[7])
        let i8 = Narrow(repeating: initial[8]), i9 = Narrow(repeating: initial[9])
        let i10 = Narrow(repeating: initial[10]), i11 = Narrow(repeating: initial[11])
        let i12 = Narrow(repeating: counter) &+ Narrow(0, 1, 2, 3)
        let i13 = Narrow(repeating: initial[13]), i14 = Narrow(repeating: initial[14])
        let i15 = Narrow(repeating: initial[15])
        var x0 = i0, x1 = i1, x2 = i2, x3 = i3
        var x4 = i4, x5 = i5, x6 = i6, x7 = i7
        var x8 = i8, x9 = i9, x10 = i10, x11 = i11
        var x12 = i12, x13 = i13, x14 = i14, x15 = i15
        for _ in 0..<10 {
            quarterRound(&x0, &x4, &x8, &x12)
            quarterRound(&x1, &x5, &x9, &x13)
            quarterRound(&x2, &x6, &x10, &x14)
            quarterRound(&x3, &x7, &x11, &x15)
            quarterRound(&x0, &x5, &x10, &x15)
            quarterRound(&x1, &x6, &x11, &x12)
            quarterRound(&x2, &x7, &x8, &x13)
            quarterRound(&x3, &x4, &x9, &x14)
        }
        transpose(x0 &+ i0, x1 &+ i1, x2 &+ i2, x3 &+ i3, word: 0, source: source, target: target)
        transpose(x4 &+ i4, x5 &+ i5, x6 &+ i6, x7 &+ i7, word: 4, source: source, target: target)
        transpose(x8 &+ i8, x9 &+ i9, x10 &+ i10, x11 &+ i11, word: 8, source: source, target: target)
        transpose(x12 &+ i12, x13 &+ i13, x14 &+ i14, x15 &+ i15, word: 12, source: source, target: target)
    }

    @inline(__always)
    private static func transpose(
        _ a: Narrow, _ b: Narrow, _ c: Narrow, _ d: Narrow,
        word: Int,
        source: UnsafeRawPointer,
        target: UnsafeMutableRawPointer
    ) {
        let offset = word * 4
        mask(Narrow(a[0], b[0], c[0], d[0]), at: offset, source: source, target: target)
        mask(Narrow(a[1], b[1], c[1], d[1]), at: offset + blockSize, source: source, target: target)
        mask(Narrow(a[2], b[2], c[2], d[2]), at: offset + blockSize * 2, source: source, target: target)
        mask(Narrow(a[3], b[3], c[3], d[3]), at: offset + blockSize * 3, source: source, target: target)
    }

    @inline(__always)
    private static func mask(_ keystream: Narrow, at offset: Int, source: UnsafeRawPointer, target: UnsafeMutableRawPointer) {
        let value = source.loadUnaligned(fromByteOffset: offset, as: Narrow.self) ^ keystream
        target.storeBytes(of: value, toByteOffset: offset, as: Narrow.self)
    }

    @inline(__always)
    private static func quarterRound(_ a: inout Wide, _ b: inout Wide, _ c: inout Wide, _ d: inout Wide) {
        a &+= b
        d = rotateLeft(d ^ a, by: 16)
        c &+= d
        b = rotateLeft(b ^ c, by: 12)
        a &+= b
        d = rotateLeft(d ^ a, by: 8)
        c &+= d
        b = rotateLeft(b ^ c, by: 7)
    }

    @inline(__always)
    private static func quarterRound(_ a: inout Narrow, _ b: inout Narrow, _ c: inout Narrow, _ d: inout Narrow) {
        a &+= b
        d = rotateLeft(d ^ a, by: 16)
        c &+= d
        b = rotateLeft(b ^ c, by: 12)
        a &+= b
        d = rotateLeft(d ^ a, by: 8)
        c &+= d
        b = rotateLeft(b ^ c, by: 7)
    }

    @inline(__always)
    private static func rotateLeft(_ value: Wide, by bits: UInt32) -> Wide {
        value &<< bits | value &>> (32 - bits)
    }

    @inline(__always)
    private static func rotateLeft(_ value: Narrow, by bits: UInt32) -> Narrow {
        value &<< bits | value &>> (32 - bits)
    }

    @inline(__always)
    private static func loadWord(_ bytes: UnsafeRawBufferPointer, at offset: Int) -> UInt32 {
        UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
    }
}

extension NowhereMorphCrypto {
    package final class AESCTR {
        static let byteLimit: UInt64 = 1 << 48
        private let cryptor: CCCryptorRef
        private let initialCounter: Data
        private var position: UInt64 = 0

        package convenience init(tcpKey: Data, nonce: Data, offset: UInt64 = 0) throws {
            guard offset <= Self.byteLimit else { throw Self.failure("stream limit exceeded") }
            let key = HMAC<SHA256>.authenticationCode(for: nonce, using: SymmetricKey(data: tcpKey))
            try self.init(key: Data(key.prefix(16)), counter: Data(repeating: 0, count: 16))
            try seek(to: offset)
        }

        package init(key: Data, counter: Data) throws {
            guard key.count == 16, counter.count == 16 else { throw Self.failure("invalid key or counter length") }
            var ref: CCCryptorRef?
            let status = key.withUnsafeBytes { keyBytes in
                counter.withUnsafeBytes { counterBytes in
                    CCCryptorCreateWithMode(
                        CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
                        CCPadding(ccNoPadding), counterBytes.baseAddress, keyBytes.baseAddress,
                        keyBytes.count, nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &ref
                    )
                }
            }
            guard status == kCCSuccess, let ref else { throw Self.failure("initialization failed (\(status))") }
            cryptor = ref
            initialCounter = counter
        }

        func seek(to offset: UInt64) throws {
            guard offset <= Self.byteLimit else { throw Self.failure("stream limit exceeded") }
            guard position != offset else { return }
            try withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { storage in
                _ = storage.initialize(from: initialCounter)
                var index = storage.count
                var carry = offset / 16
                while carry != 0 && index > 0 {
                    index -= 1
                    let sum = UInt64(storage[index]) + (carry & 0xff)
                    storage[index] = UInt8(truncatingIfNeeded: sum)
                    carry = (carry >> 8) + (sum >> 8)
                }
                let status = CCCryptorReset(cryptor, storage.baseAddress)
                guard status == kCCSuccess else { throw Self.failure("seek failed (\(status))") }
                let skip = Int(offset % 16)
                position = offset - UInt64(skip)
                if skip != 0 {
                    let part = UnsafeMutableRawBufferPointer(rebasing: UnsafeMutableRawBufferPointer(storage)[..<skip])
                    part.initializeMemory(as: UInt8.self, repeating: 0)
                    try apply(UnsafeRawBufferPointer(part), into: part)
                }
            }
        }

        deinit {
            CCCryptorRelease(cryptor)
        }

        package func apply(_ input: Data) throws -> Data {
            var output = Data(count: input.count)
            try input.withUnsafeBytes { source in
                try output.withUnsafeMutableBytes { try apply(source, into: $0) }
            }
            return output
        }

        func apply(_ input: UnsafeRawBufferPointer, into output: UnsafeMutableRawBufferPointer) throws {
            guard UInt64(input.count) <= Self.byteLimit - position else { throw Self.failure("stream limit exceeded") }
            if input.isEmpty { return }
            var written = 0
            let status = CCCryptorUpdate(
                cryptor, input.baseAddress, input.count, output.baseAddress, output.count, &written
            )
            guard status == kCCSuccess, written == input.count else {
                throw Self.failure("operation failed (\(status))")
            }
            position += UInt64(written)
        }

        private static func failure(_ detail: String) -> AnywhereError {
            .proxy(.nowhere, .protocolViolation(detail: "Morph AES \(detail)"))
        }
    }
}
