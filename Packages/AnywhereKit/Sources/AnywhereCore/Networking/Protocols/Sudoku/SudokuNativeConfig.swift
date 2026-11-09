//
//  SudokuNativeConfig.swift
//  Anywhere
//
//  Created by saba-futai on 10/18/26.
//

import Foundation
import Synchronization

package nonisolated final class SudokuNativeConfig: Sendable {
    package let serverHost: String
    package let serverPort: UInt16
    package let key: String
    package let privateKey: Data?
    package let aeadMethod: SudokuAEADMethod
    package let paddingMin: Int32
    package let paddingMax: Int32
    package let asciiMode: String
    package let customTables: [String]
    package let selectedCustomTable: String
    package let sendsTableHint: Bool
    package let pureDownlink: Bool
    package let multiplex: SudokuMultiplex
    package let httpMask: SudokuHTTPMaskConfiguration

    package init(configuration: ProxyConfiguration) throws {
        guard case .sudoku(let sudoku) = configuration.outbound else {
            throw AnywhereError.proxy(.sudoku, .invalidConfiguration(detail: "missing protocol settings"))
        }
        self.serverHost = configuration.serverAddress
        self.serverPort = configuration.serverPort
        self.aeadMethod = sudoku.aeadMethod
        self.paddingMin = Int32(sudoku.paddingMin)
        self.paddingMax = Int32(sudoku.paddingMax)
        self.asciiMode = sudoku.asciiMode.rawValue
        self.customTables = sudoku.customTables
        if sudoku.customTables.isEmpty {
            self.selectedCustomTable = ""
            self.sendsTableHint = false
        } else {
            let index: Int
            if sudoku.customTables.count == 1 {
                index = 0
            } else {
                index = Int(try SudokuNativeCrypto.randomData(count: 1)[0]) % sudoku.customTables.count
            }
            self.selectedCustomTable = sudoku.customTables[index]
            self.sendsTableHint = sudoku.customTables.count > 1
        }
        self.pureDownlink = sudoku.enablePureDownlink
        self.multiplex = sudoku.multiplex
        self.httpMask = sudoku.httpMask

        if let raw = Data(hexString: sudoku.key), raw.count == 32 || raw.count == 64 {
            self.privateKey = raw
        } else {
            self.privateKey = nil
        }
        self.key = SudokuKeyRecovery.recoverPublicKeyHex(sudoku.key) ?? sudoku.key
    }

    package var nativeMuxEnabled: Bool {
        multiplex == .on
    }
}

nonisolated private struct SudokuTableCacheKey: Hashable {
    let key: String
    let asciiMode: String
    let customTable: String
}

nonisolated private enum SudokuTableCache {
    private static let maxEntries = 16

    private struct State {
        var pairs: [SudokuTableCacheKey: SudokuTablePair] = [:]
        var accessOrder: [SudokuTableCacheKey] = []
    }

    private static let state = Mutex(State())

    static func pair(for config: SudokuNativeConfig) throws -> SudokuTablePair {
        let cacheKey = SudokuTableCacheKey(
            key: config.key,
            asciiMode: config.asciiMode,
            customTable: config.selectedCustomTable
        )
        if let cached = state.withLock({ (state: inout State) -> SudokuTablePair? in
            guard let pair = state.pairs[cacheKey] else { return nil }
            touch(cacheKey, in: &state)
            return pair
        }) {
            return cached
        }
        
        let built = try SudokuTablePair(
            key: config.key,
            asciiMode: config.asciiMode,
            customUplink: config.selectedCustomTable,
            customDownlink: config.selectedCustomTable
        )
        return state.withLock { (state: inout State) -> SudokuTablePair in
            if let existing = state.pairs[cacheKey] {
                touch(cacheKey, in: &state)
                return existing
            }
            state.pairs[cacheKey] = built
            touch(cacheKey, in: &state)
            trimIfNeeded(in: &state)
            return built
        }
    }

    private static func touch(_ key: SudokuTableCacheKey, in state: inout State) {
        state.accessOrder.removeAll { $0 == key }
        state.accessOrder.append(key)
    }

    private static func trimIfNeeded(in state: inout State) {
        while state.accessOrder.count > maxEntries, let evicted = state.accessOrder.first {
            state.accessOrder.removeFirst()
            state.pairs.removeValue(forKey: evicted)
        }
    }
}

package nonisolated final class SudokuTables: Sendable {
    private let pair: SudokuTablePair
    package let sendsTableHint: Bool

    package init(config: SudokuNativeConfig) throws {
        sendsTableHint = config.sendsTableHint
        pair = try SudokuTableCache.pair(for: config)
    }

    package func withUplink<T>(_ body: (SudokuTable) throws -> T) rethrows -> T {
        try body(pair.uplink)
    }

    package func withDownlink<T>(_ body: (SudokuTable) throws -> T) rethrows -> T {
        try body(pair.downlink)
    }

    package var hint: UInt32 { pair.uplink.hint }
}
