//
//  TsudokuCodec.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import Foundation
import CryptoKit

nonisolated final class TsudokuTables: Sendable {
    static let shared = TsudokuTables()

    static let templates: [[Int]] = [
        [0, 1, 4, 10, 15], [0, 1, 4, 11, 14], [0, 1, 5, 10, 15], [0, 1, 5, 11, 14],
        [0, 4, 5, 10, 15], [0, 4, 5, 11, 14], [0, 5, 10, 11, 14], [0, 5, 10, 11, 15],
        [0, 5, 10, 14, 15], [0, 5, 11, 14, 15], [1, 4, 5, 10, 15], [1, 4, 5, 11, 14],
        [1, 4, 10, 11, 14], [1, 4, 10, 11, 15], [1, 4, 10, 14, 15], [1, 4, 11, 14, 15],
        [2, 3, 6, 8, 13], [2, 3, 6, 9, 12], [2, 3, 7, 8, 13], [2, 3, 7, 9, 12],
        [2, 6, 7, 8, 13], [2, 6, 7, 9, 12], [2, 7, 8, 9, 12], [2, 7, 8, 9, 13],
        [2, 7, 8, 12, 13], [2, 7, 9, 12, 13], [3, 6, 7, 8, 13], [3, 6, 7, 9, 12],
        [3, 6, 8, 9, 12], [3, 6, 8, 9, 13], [3, 6, 8, 12, 13], [3, 6, 9, 12, 13],
    ]

    let grids: [UInt8]
    let projected: [UInt16]
    let nonGrid: [UInt16]
    let gridOf: [UInt16]
    let hintGrids: [UInt64]
    let puzzles: [UInt32]
    let puzzleStart: [Int]

    private init() {
        var grids: [UInt8] = []
        grids.reserveCapacity(288 * 16)
        var g = [UInt8](repeating: 0, count: 16)
        func fits(_ i: Int, _ v: UInt8) -> Bool {
            let r = i / 4, c = i % 4
            for k in 0..<i where g[k] == v {
                let kr = k / 4, kc = k % 4
                if kr == r || kc == c || (kr / 2 == r / 2 && kc / 2 == c / 2) { return false }
            }
            return true
        }
        func fill(_ i: Int) {
            if i == 16 { grids += g; return }
            for v in UInt8(0)..<4 where fits(i, v) {
                g[i] = v
                fill(i + 1)
            }
        }
        fill(0)
        self.grids = grids

        var projected = [UInt16](repeating: 0, count: 32 * 288)
        var nonGrid = [UInt16](repeating: 0, count: 32 * 736)
        var gridOf = [UInt16](repeating: 288, count: 32 * 1024)
        for (t, cells) in Self.templates.enumerated() {
            for g in 0..<288 {
                var w = 0
                for (i, c) in cells.enumerated() { w |= Int(grids[16 * g + c]) << (2 * i) }
                projected[288 * t + g] = UInt16(w)
                gridOf[1024 * t + w] = UInt16(g)
            }
            var n = 0
            for w in 0..<1024 where gridOf[1024 * t + w] == 288 {
                nonGrid[736 * t + n] = UInt16(w)
                n += 1
            }
        }
        self.projected = projected
        self.nonGrid = nonGrid
        self.gridOf = gridOf

        var hintGrids = [UInt64](repeating: 0, count: 64 * 5)
        for g in 0..<288 {
            for c in 0..<16 { hintGrids[5 * (c << 2 | Int(grids[16 * g + c])) + g >> 6] |= 1 << UInt64(g & 63) }
        }
        self.hintGrids = hintGrids

        var quads: [[UInt8]: [Int]] = [:]
        var puzzles: [UInt32] = []
        puzzles.reserveCapacity(25728)
        var puzzleStart = [Int](repeating: 0, count: 289)
        for g in 0..<288 {
            let grid = Array(grids[16 * g..<16 * g + 16])
            var name = [UInt8](repeating: 0, count: 4)
            for i in 0..<4 { name[Int(grid[i])] = UInt8(i) }
            let key = grid.map { name[Int($0)] }
            let qs: [Int]
            if let found = quads[key] {
                qs = found
            } else {
                qs = Self.quadruples(of: grid, hintGrids)
                quads[key] = qs
            }
            puzzleStart[g] = puzzles.count
            for q in qs {
                var p: UInt32 = 0
                for i in 0..<4 {
                    let c = q >> (4 * i) & 15
                    p |= UInt32(tsudokuHintByte(cell: UInt8(c), value: grid[c])) << (8 * i)
                }
                puzzles.append(p)
            }
        }
        puzzleStart[288] = puzzles.count
        self.puzzles = puzzles
        self.puzzleStart = puzzleStart
    }

    private static func quadruples(of grid: [UInt8], _ hints: [UInt64]) -> [Int] {
        var out: [Int] = []
        for a in 0..<16 {
            for b in a + 1..<16 {
                for c in b + 1..<16 {
                    for d in c + 1..<16 {
                        var count = 0
                        for w in 0..<5 {
                            var s = ~UInt64(0)
                            for x in [a, b, c, d] { s &= hints[5 * (x << 2 | Int(grid[x])) + w] }
                            count += s.nonzeroBitCount
                        }
                        if count == 1 { out.append(a | b << 4 | c << 8 | d << 12) }
                    }
                }
            }
        }
        return out
    }
}

@inline(__always)
nonisolated private func tsudokuHintByte(cell: UInt8, value: UInt8) -> UInt8 {
    let b = 0x40 | value << 4 | cell
    return b == 0x7F ? 0x0A : b
}

// MARK: - Deterministic stream

nonisolated struct TsudokuStream {
    private let key: SymmetricKey
    private var counter: UInt64 = 0
    private var block = [UInt32](repeating: 0, count: 8)
    private var offset = 8

    init(key: Data, label: String) {
        self.key = SymmetricKey(data: HMAC<SHA256>.authenticationCode(for: Data(label.utf8), using: SymmetricKey(data: key)))
    }

    mutating func next() -> UInt32 {
        if offset == 8 {
            let mac = withUnsafeBytes(of: counter.bigEndian) { HMAC<SHA256>.authenticationCode(for: $0, using: key) }
            counter += 1
            mac.withUnsafeBytes { raw in
                for i in 0..<8 { block[i] = UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: 4 * i, as: UInt32.self)) }
            }
            offset = 0
        }
        defer { offset += 1 }
        return block[offset]
    }

    mutating func intn(_ n: Int) -> Int {
        let limit = UInt32(truncatingIfNeeded: 0 &- (UInt64(1) << 32) % UInt64(n))
        while true {
            let v = next()
            if limit == 0 || v < limit { return Int(v % UInt32(n)) }
        }
    }

    mutating func perm(_ n: Int) -> [Int] {
        var p = Array(0..<n)
        for i in stride(from: n - 1, to: 0, by: -1) { p.swapAt(i, intn(i + 1)) }
        return p
    }
}

nonisolated enum TsudokuDirection: Int, Sendable {
    case up = 0
    case down = 1

    var suffix: String { self == .up ? " up" : " down" }
}

nonisolated struct TsudokuKeys: Sendable {
    var up: Data
    var down: Data

    func mapping(_ direction: TsudokuDirection, label: String) -> [UInt16] {
        var stream = TsudokuStream(key: direction == .up ? up : down, label: label + direction.suffix)
        return stream.perm(288).map(UInt16.init)
    }

    func templates(_ direction: TsudokuDirection, label: String) -> TsudokuTemplateDraws {
        TsudokuTemplateDraws(stream: TsudokuStream(key: up, label: label + " templates"), direction: direction)
    }
}

nonisolated struct TsudokuTemplateDraws {
    var stream: TsudokuStream
    let direction: TsudokuDirection

    mutating func next() -> Int {
        let up = stream.intn(32)
        let down = (up + 1 + stream.intn(31)) % 32
        return direction == .up ? up : down
    }
}

// MARK: - Randomness and padding

nonisolated struct TsudokuRNG {
    private var state = UInt64.random(in: .min ... .max)

    @inline(__always)
    mutating func next() -> UInt64 {
        state &+= 0xa0761d6478bd642f
        let r = state.multipliedFullWidth(by: state ^ 0xe7037ed1a0b428db)
        return r.high ^ r.low
    }
}

@inline(__always)
nonisolated func tsudokuBelow(_ x: UInt64, _ n: Int) -> Int {
    Int(truncatingIfNeeded: ((x >> 32) &* UInt64(n)) >> 32)
}

nonisolated struct TsudokuPadder {
    private var due: Int64
    private var u: Int64
    private let inv: Int64
    let rate: Int64

    init(rate: Double, x: UInt64) {
        self.rate = Int64(min(max(rate, 0), 1) * 65536 + 0.5)
        inv = self.rate > 0 ? ((1 << 32) + self.rate - 1) / self.rate : 0
        u = 1 + Int64(x >> 48)
        due = u &* inv
    }

    @inline(__always)
    var gap: Int { inv == 0 ? .max : Int((max(due, 0) + (1 << 32) - 1) >> 32) }

    @inline(__always)
    mutating func passed(_ n: Int) { due &-= Int64(n) << 32 }

    @inline(__always)
    mutating func spent(_ x: UInt64) {
        let next = 1 + Int64(x >> 48)
        due = min(due &+ ((1 << 16) + next - u) &* inv, ((1 << 16) + next) &* inv)
        u = next
    }
}

@inline(__always)
nonisolated private func tsudokuLoadGroup(_ p: UnsafeRawPointer) -> UInt64 {
    UInt64(p.loadUnaligned(as: UInt32.self).littleEndian) | UInt64(p.load(fromByteOffset: 4, as: UInt8.self)) << 32
}

@inline(__always)
nonisolated private func tsudokuStoreGroup(_ v: UInt64, _ p: UnsafeMutableRawPointer) {
    p.storeBytes(of: v.littleEndian, as: UInt64.self)
}

// MARK: - ASCII codec (handshake)

nonisolated final class TsudokuASCII: Sendable {
    private let grid: [Int]
    private let byteOf: [Int16]
    private let rate: Double

    init(key: Data, label: String, rate: Double) {
        var stream = TsudokuStream(key: key, label: label)
        let perm = stream.perm(288)
        var byteOf = [Int16](repeating: -1, count: 288)
        for b in 0..<256 { byteOf[perm[b]] = Int16(b) }
        grid = Array(perm[..<256])
        self.byteOf = byteOf
        self.rate = rate
    }

    func encode(_ plain: Data) -> Data {
        let tables = TsudokuTables.shared
        var rng = TsudokuRNG()
        var pad = TsudokuPadder(rate: rate, x: rng.next())
        var out = Data(capacity: plain.count * 4 * 2 + 16)
        for b in plain {
            let g = grid[Int(b)]
            var x = rng.next()
            let lo = tables.puzzleStart[g], hi = tables.puzzleStart[g + 1]
            let q = tables.puzzles[lo + tsudokuBelow(x, hi - lo)]
            var h = [UInt8(truncatingIfNeeded: q), UInt8(truncatingIfNeeded: q >> 8),
                     UInt8(truncatingIfNeeded: q >> 16), UInt8(truncatingIfNeeded: q >> 24)]
            for i in stride(from: 3, to: 0, by: -1) {
                h.swapAt(i, Int(x & 0xff) % (i + 1))
                x >>= 8
            }
            for c in h {
                while pad.gap == 0 {
                    let y = rng.next()
                    pad.spent(y)
                    out.append(0x20 + UInt8(y & 31))
                }
                pad.passed(1)
                out.append(c)
            }
        }
        return out
    }

    struct Decoder {
        let ascii: TsudokuASCII
        private var set = [UInt64](repeating: 0, count: 5)
        private var hint = 0

        init(_ ascii: TsudokuASCII) { self.ascii = ascii }

        mutating func decode(_ src: UnsafeRawBufferPointer, into dst: inout Data, want: Int) throws -> Int {
            let hints = TsudokuTables.shared.hintGrids
            var used = 0
            while used < src.count && dst.count < want {
                var c = src[used]
                used += 1
                if c == 0x0A {
                    c = 0x7F
                } else if c >= 0x20 && c < 0x40 {
                    continue
                } else if c < 0x40 || c > 0x7F {
                    throw TsudokuError.handshake
                }
                let h = 5 * (Int(c & 0xF) << 2 | Int(c >> 4 & 3))
                for w in 0..<5 { set[w] = hint == 0 ? hints[h + w] : set[w] & hints[h + w] }
                hint += 1
                guard hint == 4 else { continue }
                hint = 0
                var g = -1
                for w in 0..<5 where set[w] != 0 {
                    guard g < 0, set[w] & (set[w] - 1) == 0 else { throw TsudokuError.handshake }
                    g = w << 6 | set[w].trailingZeroBitCount
                }
                guard g >= 0, ascii.byteOf[g] >= 0 else { throw TsudokuError.handshake }
                dst.append(UInt8(ascii.byteOf[g]))
            }
            return used
        }
    }
}

// MARK: - Packed codec (session stream)

nonisolated private let tsudokuEpochSymbols = 1 << 14
nonisolated private let tsudokuChunk = 256

nonisolated final class TsudokuPackedEncoder {
    private let grid: [UInt16]
    private var draws: TsudokuTemplateDraws
    private let enc = UnsafeMutablePointer<UInt16>.allocate(capacity: 1024)
    private let staged = UnsafeMutablePointer<UInt16>.allocate(capacity: tsudokuChunk)
    private let before = UnsafeMutablePointer<UInt8>.allocate(capacity: tsudokuChunk)
    private var left = 0
    private var rng = TsudokuRNG()
    private var pad: TsudokuPadder

    init(keys: TsudokuKeys, direction: TsudokuDirection, rate: Double) {
        grid = keys.mapping(direction, label: "tsudoku packed")
        draws = keys.templates(direction, label: "tsudoku packed")
        pad = TsudokuPadder(rate: rate, x: rng.next())
        rotate()
    }

    deinit {
        enc.deallocate()
        staged.deallocate()
        before.deallocate()
    }

    private func rotate() {
        let t = draws.next()
        let tables = TsudokuTables.shared
        for b in 0..<256 { enc[b] = tables.projected[288 * t + Int(grid[b])] }
        for i in 0..<736 { enc[256 + i] = tables.nonGrid[736 * t + i] }
        for i in 0..<32 { enc[256 + 736 + i] = tables.projected[288 * t + Int(grid[256 + i])] }
        left = tsudokuEpochSymbols
    }

    func capacity(for n: Int) -> Int {
        let symbols = n + Int((Int64(n) * pad.rate) >> 16) + 6
        return (symbols + 3) / 4 * 5 + 8
    }

    func encode(_ src: UnsafeRawBufferPointer, into dst: UnsafeMutableRawPointer) -> Int {
        guard var p = src.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return 0 }
        var rest = src.count, w = 0
        let enc = enc
        if pad.rate == 0 {
            var left = left
            while rest >= 4 {
                tsudokuStoreGroup(UInt64(enc[Int(p[0])]) | UInt64(enc[Int(p[1])]) << 10 |
                    UInt64(enc[Int(p[2])]) << 20 | UInt64(enc[Int(p[3])]) << 30, dst + w)
                w += 5
                p += 4
                rest -= 4
                left -= 4
                if left == 0 {
                    rotate()
                    left = tsudokuEpochSymbols
                }
            }
            self.left = left
        }
        var pad = pad, rng = rng
        let sym = staged, before = before, pool = enc + 256
        while rest > 0 {
            let limit = min(tsudokuChunk, left)
            before.initialize(repeating: 0, count: tsudokuChunk)
            var n = 0, m = 0, at = 0
            while true {
                n = min(rest, limit - m)
                let k = at + min(pad.gap, n - at)
                if k >= n && !(n == rest && (n + m) % 4 != 0) { break }
                pad.passed(k - at)
                at = k
                let x = rng.next()
                pad.spent(x)
                sym[k + m] = pool[Int(((x & 0xffff_ffff) &* 768) >> 32)]
                before[k] &+= 1
                m += 1
            }
            pad.passed(n - at)
            var shift = 0
            for j in 0..<n {
                shift += Int(before[j])
                sym[j + shift] = enc[Int(p[j])]
            }
            p += n
            rest -= n
            var i = 0
            while i < n + m {
                tsudokuStoreGroup(UInt64(sym[i]) | UInt64(sym[i + 1]) << 10 |
                    UInt64(sym[i + 2]) << 20 | UInt64(sym[i + 3]) << 30, dst + w)
                w += 5
                i += 4
            }
            left -= n + m
            if left == 0 { rotate() }
        }
        self.pad = pad
        self.rng = rng
        return w
    }
}

nonisolated final class TsudokuPackedDecoder {
    private let grid: [UInt16]
    private var draws: TsudokuTemplateDraws
    private let dec = UnsafeMutablePointer<Int16>.allocate(capacity: 1024)
    private var left = 0

    init(keys: TsudokuKeys, direction: TsudokuDirection) {
        grid = keys.mapping(direction, label: "tsudoku packed")
        draws = keys.templates(direction, label: "tsudoku packed")
        rotate()
    }

    deinit { dec.deallocate() }

    private func rotate() {
        let t = draws.next()
        let tables = TsudokuTables.shared
        dec.initialize(repeating: -1, count: 1024)
        for b in 0..<256 { dec[Int(tables.projected[288 * t + Int(grid[b])])] = Int16(b) }
        left = tsudokuEpochSymbols
    }

    func decode(_ buf: UnsafeMutableRawPointer, groups: Int) -> Int {
        let dec = dec, out = buf.assumingMemoryBound(to: UInt8.self)
        var left = left, j = 0
        for g in 0..<groups {
            let x = tsudokuLoadGroup(buf + 5 * g)
            var v = dec[Int(x & 1023)]
            out[j] = UInt8(truncatingIfNeeded: v)
            var n = 1 + Int(v >> 15)
            v = dec[Int(x >> 10 & 1023)]
            out[j + n] = UInt8(truncatingIfNeeded: v)
            n += 1 + Int(v >> 15)
            v = dec[Int(x >> 20 & 1023)]
            out[j + n] = UInt8(truncatingIfNeeded: v)
            n += 1 + Int(v >> 15)
            v = dec[Int(x >> 30 & 1023)]
            out[j + n] = UInt8(truncatingIfNeeded: v)
            j += n + 1 + Int(v >> 15)
            left -= 4
            if left == 0 {
                rotate()
                left = tsudokuEpochSymbols
            }
        }
        self.left = left
        return j
    }
}

// MARK: - Datagram codec (native UDP)

nonisolated final class TsudokuDatagrams: Sendable {
    private let grid: [UInt16]
    private let byteOf: [Int16]
    private let base: Int
    private let sel: [Int]

    init(keys: TsudokuKeys, direction: TsudokuDirection) {
        grid = keys.mapping(direction, label: "tsudoku datagram")
        var byteOf = [Int16](repeating: -1, count: 289)
        for b in 0..<256 { byteOf[Int(grid[b])] = Int16(b) }
        self.byteOf = byteOf
        var draws = keys.templates(direction, label: "tsudoku datagram")
        base = draws.next()
        sel = (0..<256).map { _ in draws.next() }
    }

    func decode(_ buf: UnsafeMutableRawBufferPointer) -> Int? {
        guard let raw = buf.baseAddress, buf.count > 0, buf.count % 5 == 0 else { return nil }
        let tables = TsudokuTables.shared
        let bytes = raw.assumingMemoryBound(to: UInt8.self)
        let selector = byteOf[Int(tables.gridOf[1024 * base + (Int(bytes[0]) | Int(bytes[1] & 3) << 8)])]
        guard selector >= 0 else { return nil }
        return tables.gridOf.withUnsafeBufferPointer { gridOf in
            byteOf.withUnsafeBufferPointer { byteOf in
                let tab = gridOf.baseAddress! + 1024 * sel[Int(selector)]
                @inline(__always) func symbol(_ s: UInt64) -> Int16 { byteOf[Int(tab[Int(s & 1023)])] }
                var x = UInt64(bytes[1]) >> 2 | UInt64(bytes[2]) << 6 | UInt64(bytes[3]) << 14 | UInt64(bytes[4]) << 22
                var j = 0
                for _ in 0..<3 {
                    let v = symbol(x)
                    bytes[j] = UInt8(truncatingIfNeeded: v)
                    j += 1 + Int(v >> 15)
                    x >>= 10
                }
                for g in 1..<buf.count / 5 {
                    let x = tsudokuLoadGroup(raw + 5 * g)
                    var v = symbol(x)
                    bytes[j] = UInt8(truncatingIfNeeded: v)
                    var n = 1 + Int(v >> 15)
                    v = symbol(x >> 10)
                    bytes[j + n] = UInt8(truncatingIfNeeded: v)
                    n += 1 + Int(v >> 15)
                    v = symbol(x >> 20)
                    bytes[j + n] = UInt8(truncatingIfNeeded: v)
                    n += 1 + Int(v >> 15)
                    v = symbol(x >> 30)
                    bytes[j + n] = UInt8(truncatingIfNeeded: v)
                    j += n + 1 + Int(v >> 15)
                }
                return j
            }
        }
    }

    final class Encoder {
        private let tables: TsudokuDatagrams
        private var rng = TsudokuRNG()
        private var pad: TsudokuPadder

        init(_ tables: TsudokuDatagrams, rate: Double) {
            self.tables = tables
            pad = TsudokuPadder(rate: rate, x: rng.next())
        }

        func capacity(for n: Int) -> Int {
            let symbols = 7 + n + Int((Int64(n) * pad.rate) >> 16)
            return (symbols + 3) / 4 * 5 + 8
        }

        func encode(_ src: UnsafeRawBufferPointer, into dst: UnsafeMutableRawPointer) -> Int {
            let t = TsudokuTables.shared
            var rng = rng, pad = pad
            var x = rng.next()
            let template = tables.sel[Int(x & 0xff)]
            return t.projected.withUnsafeBufferPointer { projected in
                tables.grid.withUnsafeBufferPointer { grid in
                    let proj = projected.baseAddress! + 288 * template
                    @inline(__always) func symbol(_ b: UInt8) -> UInt64 { UInt64(proj[Int(grid[Int(b)])]) }
                    var p = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
                    var rest = src.count, w = 0
                    var acc = UInt64(projected[288 * tables.base + Int(grid[Int(x & 0xff)])]), m = 1
                    while true {
                        var k = min(pad.gap, rest)
                        pad.passed(k)
                        rest -= k
                        while m != 0 && k > 0 {
                            acc |= symbol(p[0]) << (10 * UInt64(m))
                            p += 1
                            k -= 1
                            m += 1
                            if m == 4 {
                                tsudokuStoreGroup(acc, dst + w)
                                w += 5
                                acc = 0
                                m = 0
                            }
                        }
                        while k >= 4 {
                            tsudokuStoreGroup(symbol(p[0]) | symbol(p[1]) << 10 | symbol(p[2]) << 20 | symbol(p[3]) << 30, dst + w)
                            w += 5
                            p += 4
                            k -= 4
                        }
                        while k > 0 {
                            acc |= symbol(p[0]) << (10 * UInt64(m))
                            p += 1
                            k -= 1
                            m += 1
                        }
                        if rest == 0 && m == 0 { break }
                        x = rng.next()
                        pad.spent(x)
                        let i = Int(((x & 0xffff_ffff) &* 768) >> 32)
                        let s = i < 736 ? UInt64(t.nonGrid[736 * template + i]) : UInt64(proj[Int(grid[256 + i - 736])])
                        acc |= s << (10 * UInt64(m))
                        m += 1
                        if m == 4 {
                            tsudokuStoreGroup(acc, dst + w)
                            w += 5
                            acc = 0
                            m = 0
                        }
                    }
                    self.rng = rng
                    self.pad = pad
                    return w
                }
            }
        }
    }
}

// MARK: - Errors and encodings

nonisolated enum TsudokuError {
    static let handshake = AnywhereError.proxy(.sudoku, .protocolViolation(detail: "tsudoku handshake failed"))
    static let key = AnywhereError.proxy(.sudoku, .invalidConfiguration(detail: "tsudoku: malformed key"))
    static let closed = AnywhereError.proxy(.sudoku, .connectionClosed(detail: nil))
    static func violation(_ detail: String) -> AnywhereError { .proxy(.sudoku, .protocolViolation(detail: detail)) }
}

nonisolated extension Data {
    init?(tsudokuBase64URL s: String) {
        var b = s.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        b = b.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        b += String(repeating: "=", count: (4 - b.count % 4) % 4)
        self.init(base64Encoded: b)
    }

    var tsudokuBase64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
