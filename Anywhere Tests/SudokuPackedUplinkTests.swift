//
//  SudokuPackedUplinkTests.swift
//  Anywhere
//

import Testing
import Foundation
@testable import Anywhere

struct SudokuPackedUplinkTests {
    private static let modes = ["prefer_ascii", "prefer_entropy", "up_ascii_down_entropy", "up_entropy_down_ascii"]
    private static let sizes = [1, 2, 3, 4, 5, 13, 14, 15, 16, 17, 100, 4096, 65_521]

    private func randomData(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }

    private func decodeAll(_ wire: Data, table: SudokuTable) throws -> Data {
        var decoder = SudokuPackedDecoder(table: table)
        var out = try decoder.decode(wire, table: table, limit: Int.max)
        while true {
            let more = try decoder.decode(Data(), table: table, limit: Int.max)
            if more.isEmpty { break }
            out.append(more)
        }
        return out
    }

    @Test(arguments: modes, [0, 10, 100])
    func packedEncodingRoundTrips(mode: String, paddingPercent: Int32) throws {
        let pair = try SudokuTablePair(key: "packed-uplink-test", asciiMode: mode, customUplink: "", customDownlink: "")
        var rng = SudokuRandom(seed: 42)
        let threshold = rng.pickPaddingThreshold(min: paddingPercent, max: paddingPercent)
        for size in Self.sizes {
            let data = randomData(size)
            let wire = pair.uplink.encodePacked(data, rng: &rng, paddingThreshold: threshold)
            #expect(try decodeAll(wire, table: pair.uplink) == data, "mode \(mode) size \(size)")
        }
    }

    @Test func customTableRoundTrips() throws {
        let pair = try SudokuTablePair(key: "packed-uplink-custom", asciiMode: "prefer_entropy", customUplink: "xpxvvpvv", customDownlink: "xpxvvpvv")
        var rng = SudokuRandom(seed: 7)
        let threshold = rng.pickPaddingThreshold(min: 5, max: 15)
        for size in Self.sizes {
            let data = randomData(size)
            let wire = pair.uplink.encodePacked(data, rng: &rng, paddingThreshold: threshold)
            #expect(try decodeAll(wire, table: pair.uplink) == data, "size \(size)")
        }
    }

    /// Writes are separate calls on one stream; every call must end on a byte boundary so the
    /// concatenated wire decodes to the concatenated plaintext.
    @Test(arguments: modes)
    func consecutiveWritesDecodeAsOneStream(mode: String) throws {
        let pair = try SudokuTablePair(key: "packed-uplink-stream", asciiMode: mode, customUplink: "", customDownlink: "")
        var rng = SudokuRandom(seed: 99)
        let threshold = rng.pickPaddingThreshold(min: 5, max: 15)
        var plain = Data()
        var wire = Data()
        for size in [1, 2, 7, 3, 14, 1, 1, 2, 500, 31, 2] {
            let chunk = randomData(size)
            plain.append(chunk)
            wire.append(pair.uplink.encodePacked(chunk, rng: &rng, paddingThreshold: threshold))
        }
        #expect(try decodeAll(wire, table: pair.uplink) == plain)
    }

    @Test func packedUsesFewerWireBytes() throws {
        let pair = try SudokuTablePair(key: "packed-uplink-size", asciiMode: "prefer_entropy", customUplink: "", customDownlink: "")
        var rng = SudokuRandom(seed: 1)
        let threshold = rng.pickPaddingThreshold(min: 5, max: 15)
        let data = randomData(64 * 1024)
        var pure = 0
        var packed = 0
        for offset in stride(from: 0, to: data.count, by: 16 * 1024) {
            let chunk = data.subdata(in: offset..<(offset + 16 * 1024))
            pure += pair.uplink.encode(chunk, rng: &rng, paddingThreshold: threshold).count
            packed += pair.uplink.encodePacked(chunk, rng: &rng, paddingThreshold: threshold).count
        }
        #expect(packed * 2 < pure, "pure \(pure) packed \(packed)")
    }

    @Test func shortLinkCarriesPackedUplink() throws {
        let json = #"{"h":"example.com","p":443,"k":"test-key","a":"entropy","e":"chacha20-poly1305","x":true,"u":true}"#
        let url = "sudoku://" + Data(json.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let parsed = try ProxyConfiguration.parse(url: url)
        guard case .sudoku(let sudoku) = parsed.outbound else {
            Issue.record("not a sudoku configuration")
            return
        }
        #expect(sudoku.packedUplink)
        #expect(!sudoku.enablePureDownlink)

        let reparsed = try ProxyConfiguration.parse(url: parsed.toURLString())
        guard case .sudoku(let again) = reparsed.outbound else {
            Issue.record("export lost the sudoku configuration")
            return
        }
        #expect(again.packedUplink)
    }

    @Test func packedUplinkDefaultsOffAndSurvivesCoding() throws {
        var config = SudokuConfiguration(key: "k")
        #expect(!config.packedUplink)
        let legacy = try JSONDecoder().decode(SudokuConfiguration.self, from: JSONEncoder().encode(config))
        #expect(!legacy.packedUplink)
        config.packedUplink = true
        let decoded = try JSONDecoder().decode(SudokuConfiguration.self, from: JSONEncoder().encode(config))
        #expect(decoded.packedUplink)
    }
}
