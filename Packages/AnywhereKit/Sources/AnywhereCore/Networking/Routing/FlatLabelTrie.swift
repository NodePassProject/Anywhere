//
//  FlatLabelTrie.swift
//  Anywhere
//
//  Created by NodePassProject on 5/18/26.
//

import Foundation

// MARK: - Succinct bitvector

nonisolated fileprivate struct LOUDSBitVectorBuilder {
    private var words: ContiguousArray<UInt64> = []
    private var nbits: Int = 0

    mutating func append(_ bit: Bool) {
        let w = nbits >> 6
        if w >= words.count { words.append(0) }
        if bit { words[w] |= (UInt64(1) << UInt64(nbits & 63)) }
        nbits += 1
    }

    func build() -> LOUDSBitVector {
        var rank = ContiguousArray<UInt32>(repeating: 0, count: words.count + 1)
        var acc: UInt32 = 0
        for i in 0..<words.count {
            rank[i] = acc
            acc &+= UInt32(words[i].nonzeroBitCount)
        }
        rank[words.count] = acc
        return LOUDSBitVector(words: words, rank: rank, nbits: nbits)
    }
}

nonisolated fileprivate struct LOUDSBitVector {
    let words: ContiguousArray<UInt64>
    let rank: ContiguousArray<UInt32>
    let nbits: Int

    @inline(__always)
    func rank1(_ i: Int) -> Int {
        let w = i >> 6, rem = i & 63
        var r = Int(rank[w])
        if rem != 0 { r += (words[w] & ((UInt64(1) << UInt64(rem)) &- 1)).nonzeroBitCount }
        return r
    }

    @inline(__always)
    func select0(_ k: Int) -> Int {
        var lo = 0, hi = words.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            let bitsUpTo = Swift.min((mid + 1) << 6, nbits)
            if bitsUpTo - Int(rank[mid + 1]) < k { lo = mid + 1 } else { hi = mid }
        }
        let w = lo
        var remaining = k - ((w << 6) - Int(rank[w]))
        let valid = Swift.min(64, nbits - (w << 6))
        let mask: UInt64 = valid >= 64 ? ~0 : ((UInt64(1) << UInt64(valid)) &- 1)
        var word = (~words[w]) & mask
        var pos = 0
        while true {
            pos = word.trailingZeroBitCount
            remaining -= 1
            if remaining == 0 { break }
            word &= word &- 1
        }
        return (w << 6) + pos
    }

    var byteSize: Int { words.count * 8 + rank.count * MemoryLayout<UInt32>.stride }
}

// MARK: - FlatLabelTrie

package nonisolated struct FlatLabelTrie<Payload> {

    fileprivate let louds: LOUDSBitVector
    fileprivate let term: LOUDSBitVector

    fileprivate let labelOff: ContiguousArray<Int32>
    fileprivate let labelBytes: ContiguousArray<UInt8>

    fileprivate let payloadTable: ContiguousArray<Payload>

    fileprivate let nodeCount: Int

    package let isEmpty: Bool

    package init() {
        let empty = LOUDSBitVectorBuilder().build()
        louds = empty
        term = empty
        labelOff = []
        labelBytes = []
        payloadTable = []
        nodeCount = 0
        isEmpty = true
    }

    fileprivate init(
        louds: LOUDSBitVector,
        term: LOUDSBitVector,
        labelOff: ContiguousArray<Int32>,
        labelBytes: ContiguousArray<UInt8>,
        payloadTable: ContiguousArray<Payload>,
        nodeCount: Int,
        isEmpty: Bool
    ) {
        self.louds = louds
        self.term = term
        self.labelOff = labelOff
        self.labelBytes = labelBytes
        self.payloadTable = payloadTable
        self.nodeCount = nodeCount
        self.isEmpty = isEmpty
    }

    // MARK: - Read API

    package func lookup(_ host: UnsafeBufferPointer<UInt8>) -> Payload? {
        guard nodeCount > 0 else { return nil }

        var deepest: Payload? = nil
        var node = 0

        let dot = UInt8(ascii: ".")
        var end = host.count
        while end > 0 {
            var start = end
            while start > 0 && host[start - 1] != dot { start -= 1 }
            let labelLen = end - start
            if labelLen == 0 { end = start - 1; continue }

            let z1 = louds.select0(node + 1)
            let z2 = louds.select0(node + 2)
            let childCount = z2 - z1 - 1
            if childCount == 0 { return deepest }
            let firstChildID = louds.rank1(z1 + 2) - 1

            var lo = firstChildID, hi = firstChildID + childCount
            var found = -1
            while lo < hi {
                let mid = (lo + hi) >> 1
                let o = Int(labelOff[mid]); let n = Int(labelOff[mid + 1]) - o
                let m = Swift.min(n, labelLen)
                var k = 0; var c = 0
                while k < m {
                    let a = labelBytes[o + k], b = host[start + k]
                    if a != b { c = a < b ? -1 : 1; break }
                    k += 1
                }
                if c == 0 { c = (n == labelLen) ? 0 : (n < labelLen ? -1 : 1) }
                if c < 0 { lo = mid + 1 } else if c > 0 { hi = mid } else { found = mid; break }
            }

            if found < 0 { return deepest }
            node = found
            let r = term.rank1(node)
            if term.rank1(node + 1) - r == 1 { deepest = payloadTable[r] }

            end = start - 1
        }

        return deepest
    }
}

nonisolated extension FlatLabelTrie: Sendable where Payload: Sendable {}

// MARK: - Builder

package nonisolated final class FlatLabelTrieBuilder<Payload> {

    private final class BuildNode {
        var children: [String: BuildNode] = [:]
        var payload: Payload?
    }

    private var buildRoot: BuildNode? = BuildNode()
    private var isEmpty = true

    package init() {}

    @discardableResult
    package func insert(suffix: String, payload: Payload) -> Bool {
        var node = buildRoot!
        for labelSub in suffix.split(separator: ".").reversed() {
            let label = String(labelSub)
            if let child = node.children[label] {
                node = child
            } else {
                let child = BuildNode()
                node.children[label] = child
                node = child
            }
        }
        let wasNewTerminal = node.payload == nil
        node.payload = payload
        isEmpty = false
        return wasNewTerminal
    }

    package func freeze() -> FlatLabelTrie<Payload> {
        guard let root = buildRoot else { return FlatLabelTrie() }

        var queue: [BuildNode] = []
        queue.reserveCapacity(64)
        queue.append(root)

        var louds = LOUDSBitVectorBuilder()
        var term = LOUDSBitVectorBuilder()
        louds.append(true); louds.append(false)
        var labelOffsets: [Int32] = [0, 0]
        var bytes: [UInt8] = []
        var termFlags: [Bool] = [false]
        var payloads: [Payload] = []

        var head = 0
        while head < queue.count {
            let node = queue[head]; head += 1
            let sortedChildren = node.children.sorted { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }
            for (label, child) in sortedChildren {
                louds.append(true)
                queue.append(child)
                bytes.append(contentsOf: label.utf8)
                labelOffsets.append(Int32(bytes.count))
                if let p = child.payload { termFlags.append(true); payloads.append(p) }
                else { termFlags.append(false) }
            }
            louds.append(false)
        }

        for f in termFlags { term.append(f) }
        buildRoot = nil
        return FlatLabelTrie(
            louds: louds.build(), term: term.build(),
            labelOff: ContiguousArray(labelOffsets), labelBytes: ContiguousArray(bytes),
            payloadTable: ContiguousArray(payloads), nodeCount: queue.count, isEmpty: isEmpty
        )
    }
}

// MARK: - Bulk construction

nonisolated extension FlatLabelTrieBuilder {
    package struct BulkEntry {
        package var offset: Int32
        package var length: Int32
        package var payload: Payload
        package var order: Int32
    }
}

nonisolated extension FlatLabelTrieBuilder.BulkEntry: Sendable where Payload: Sendable {}

nonisolated extension FlatLabelTrieBuilder {
    package static func buildBulk(base: UnsafeBufferPointer<UInt8>, entries: inout [BulkEntry]) -> FlatLabelTrie<Payload> {
        let dot = UInt8(ascii: ".")

        entries.sort { a, b in
            let c = Self.compareReversedLabels(base, a.offset, a.length, b.offset, b.length, dot: dot)
            return c != 0 ? c < 0 : a.order < b.order
        }

        var nodeParent: [Int32] = [-1]
        var nodeLabelOffset: [Int32] = [0]
        var nodeLabelLength: [Int32] = [0]
        var payloads: [Payload?] = [nil]

        var stackNode: [Int32] = [0]
        var stackLabelOffset: [Int32] = []
        var stackLabelLength: [Int32] = []

        var labelOffset: [Int32] = []
        var labelLength: [Int32] = []
        labelOffset.reserveCapacity(8)
        labelLength.reserveCapacity(8)

        for entry in entries {
            labelOffset.removeAll(keepingCapacity: true)
            labelLength.removeAll(keepingCapacity: true)
            var end = Int(entry.offset) + Int(entry.length)
            let low = Int(entry.offset)
            while let label = Self.nextLabel(base, &end, low, dot) {
                labelOffset.append(Int32(label.start))
                labelLength.append(Int32(label.length))
            }

            var matched = 0
            let openLabels = stackNode.count - 1
            while matched < labelOffset.count, matched < openLabels,
                  Self.bytesEqual(
                    base,
                    labelOffset[matched],
                    labelLength[matched],
                    stackLabelOffset[matched],
                    stackLabelLength[matched]
                  ) {
                matched += 1
            }

            if stackNode.count > matched + 1 {
                stackNode.removeLast(stackNode.count - (matched + 1))
                stackLabelOffset.removeLast(stackLabelOffset.count - matched)
                stackLabelLength.removeLast(stackLabelLength.count - matched)
            }

            var k = matched
            while k < labelOffset.count {
                let id = Int32(nodeParent.count)
                nodeParent.append(stackNode[stackNode.count - 1])
                nodeLabelOffset.append(labelOffset[k])
                nodeLabelLength.append(labelLength[k])
                payloads.append(nil)
                stackNode.append(id)
                stackLabelOffset.append(labelOffset[k])
                stackLabelLength.append(labelLength[k])
                k += 1
            }

            payloads[Int(stackNode[stackNode.count - 1])] = entry.payload
        }

        let n = nodeParent.count
        var cursor = [Int32](repeating: 0, count: n)
        for i in 1..<n { cursor[Int(nodeParent[i])] += 1 }
        var starts = [Int32](repeating: 0, count: n + 1)
        for v in 0..<n { starts[v + 1] = starts[v] + cursor[v] }
        for v in 0..<n { cursor[v] = starts[v] }
        var targets = [Int32](repeating: 0, count: Int(starts[n]))
        for i in 1..<n {
            let parent = Int(nodeParent[i])
            targets[Int(cursor[parent])] = Int32(i)
            cursor[parent] += 1
        }

        var order: [Int32] = []
        order.reserveCapacity(n)
        order.append(0)

        var louds = LOUDSBitVectorBuilder()
        var term = LOUDSBitVectorBuilder()
        louds.append(true); louds.append(false)
        var labelOffsets: [Int32] = [0, 0]
        var bytes: [UInt8] = []
        bytes.reserveCapacity(n * 7)
        var termFlags: [Bool] = [false]
        var payloadsOut: [Payload] = []

        var head = 0
        while head < order.count {
            let cid = Int(order[head]); head += 1
            let lo = Int(starts[cid]), hi = Int(starts[cid + 1])
            for e in lo..<hi {
                let childCid = Int(targets[e])
                order.append(Int32(childCid))
                louds.append(true)
                let off = Int(nodeLabelOffset[childCid]), len = Int(nodeLabelLength[childCid])
                for j in 0..<len { bytes.append(base[off + j]) }
                labelOffsets.append(Int32(bytes.count))
                if let p = payloads[childCid] { termFlags.append(true); payloadsOut.append(p) }
                else { termFlags.append(false) }
            }
            louds.append(false)
        }

        for f in termFlags { term.append(f) }
        return FlatLabelTrie(
            louds: louds.build(), term: term.build(),
            labelOff: ContiguousArray(labelOffsets), labelBytes: ContiguousArray(bytes),
            payloadTable: ContiguousArray(payloadsOut), nodeCount: order.count, isEmpty: entries.isEmpty
        )
    }

    private static func nextLabel(_ base: UnsafeBufferPointer<UInt8>, _ end: inout Int, _ low: Int, _ dot: UInt8) -> (start: Int, length: Int)? {
        while end > low {
            var start = end
            while start > low && base[start - 1] != dot { start -= 1 }
            let length = end - start
            end = start - 1
            if length > 0 { return (start, length) }
        }
        return nil
    }

    private static func bytesEqual(_ base: UnsafeBufferPointer<UInt8>, _ off1: Int32, _ len1: Int32, _ off2: Int32, _ len2: Int32) -> Bool {
        guard len1 == len2 else { return false }
        let a = Int(off1), b = Int(off2)
        var k = 0
        while k < Int(len1) {
            if base[a + k] != base[b + k] { return false }
            k += 1
        }
        return true
    }

    private static func compareReversedLabels(_ base: UnsafeBufferPointer<UInt8>, _ aOff: Int32, _ aLen: Int32, _ bOff: Int32, _ bLen: Int32, dot: UInt8) -> Int {
        var aEnd = Int(aOff) + Int(aLen); let aLow = Int(aOff)
        var bEnd = Int(bOff) + Int(bLen); let bLow = Int(bOff)
        while true {
            let a = nextLabel(base, &aEnd, aLow, dot)
            let b = nextLabel(base, &bEnd, bLow, dot)
            if a == nil && b == nil { return 0 }
            guard let labelA = a else { return -1 }
            guard let lb = b else { return 1 }
            let n = min(labelA.length, lb.length)
            var k = 0
            while k < n {
                let x = base[labelA.start + k], y = base[lb.start + k]
                if x != y { return x < y ? -1 : 1 }
                k += 1
            }
            if labelA.length != lb.length { return labelA.length < lb.length ? -1 : 1 }
        }
    }
}
