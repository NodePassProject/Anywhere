//
//  SudokuConfiguration.swift
//  Anywhere
//
//  Created by saba-futai on 4/23/26.
//

import Foundation

package nonisolated enum SudokuAEADMethod: String, CaseIterable, Codable, Hashable {
    case chacha20Poly1305 = "chacha20-poly1305"
    case aes128GCM = "aes-128-gcm"
    case none = "none"

    package var displayName: String {
        switch self {
        case .chacha20Poly1305:
            "ChaCha20-Poly1305"
        case .aes128GCM:
            "AES-128-GCM"
        case .none:
            "None"
        }
    }
}

package nonisolated enum SudokuASCIIMode: String, CaseIterable, Codable, Hashable {
    case preferEntropy = "prefer_entropy"
    case preferASCII = "prefer_ascii"
    case upASCIIToDownEntropy = "up_ascii_down_entropy"
    case upEntropyToDownASCII = "up_entropy_down_ascii"

    package init?(normalized value: String) {
        let raw = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch raw {
        case "", "entropy", "prefer_entropy":
            self = .preferEntropy
        case "ascii", "prefer_ascii":
            self = .preferASCII
        case "up_ascii_down_entropy":
            self = .upASCIIToDownEntropy
        case "up_entropy_down_ascii":
            self = .upEntropyToDownASCII
        default:
            return nil
        }
    }

    package var displayName: String {
        switch self {
        case .preferEntropy:
            "Prefer Entropy"
        case .preferASCII:
            "Prefer ASCII"
        case .upASCIIToDownEntropy:
            "Up ASCII / Down Entropy"
        case .upEntropyToDownASCII:
            "Up Entropy / Down ASCII"
        }
    }

    package var shortLinkToken: String {
        switch self {
        case .preferEntropy:
            "entropy"
        case .preferASCII:
            "ascii"
        case .upASCIIToDownEntropy, .upEntropyToDownASCII:
            rawValue
        }
    }
}

package nonisolated enum SudokuHTTPMaskMode: String, CaseIterable, Codable, Hashable {
    case legacy
    case stream
    case poll
    case auto
    case ws

    package var displayName: String {
        switch self {
        case .legacy:
            "Legacy"
        case .stream:
            "Stream"
        case .poll:
            "Poll"
        case .auto:
            "Auto"
        case .ws:
            "WebSocket"
        }
    }
}

package nonisolated enum SudokuMultiplex: String, CaseIterable, Codable, Hashable {
    case off
    case auto
    case on

    package init(normalized value: String) {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "auto":
            self = .auto
        case "on":
            self = .on
        default:
            self = .off
        }
    }

    package var displayName: String { rawValue.uppercased() }
}

package nonisolated enum TsudokuUDP: String, CaseIterable, Codable, Hashable {
    case off
    case on
    case force

    package var displayName: String { rawValue.uppercased() }
}

package nonisolated struct SudokuHTTPMaskConfiguration: Codable, Hashable {
    package var disable: Bool
    package var mode: SudokuHTTPMaskMode
    package var tls: Bool
    package var host: String
    package var pathRoot: String

    package init(
        disable: Bool = false,
        mode: SudokuHTTPMaskMode = .legacy,
        tls: Bool = false,
        host: String = "",
        pathRoot: String = ""
    ) {
        self.disable = disable
        self.mode = mode
        self.tls = tls
        self.host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        self.pathRoot = SudokuHTTPMaskConfiguration.normalizePathRoot(pathRoot)
    }

    package static func normalizePathRoot(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return "" }
        let isAllowed: (UInt8) -> Bool = {
            ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 95 || $0 == 45
        }
        guard trimmed.utf8.allSatisfy(isAllowed) else { return "" }
        return trimmed
    }
}

package nonisolated struct SudokuConfiguration: Codable, Hashable {
    package var key: String
    package var aeadMethod: SudokuAEADMethod
    package var paddingMin: Int
    package var paddingMax: Int
    package var asciiMode: SudokuASCIIMode
    package var customTables: [String]
    package var enablePureDownlink: Bool
    package var multiplex: SudokuMultiplex
    package var httpMask: SudokuHTTPMaskConfiguration

    package var tsumux: Bool
    package var serverKey: String
    package var paddingRate: Double
    package var udp: TsudokuUDP
    package var httpht: Bool
    package var httphtHost: String

    package init(
        key: String,
        aeadMethod: SudokuAEADMethod = .chacha20Poly1305,
        paddingMin: Int = 5,
        paddingMax: Int = 15,
        asciiMode: SudokuASCIIMode = .preferEntropy,
        customTables: [String] = [],
        enablePureDownlink: Bool = true,
        multiplex: SudokuMultiplex = .off,
        httpMask: SudokuHTTPMaskConfiguration = .init(),
        tsumux: Bool = false,
        serverKey: String = "",
        paddingRate: Double = 0,
        udp: TsudokuUDP = .on,
        httpht: Bool = false,
        httphtHost: String = ""
    ) {
        self.key = key.trimmingCharacters(in: .whitespacesAndNewlines)
        self.aeadMethod = aeadMethod
        self.paddingMin = max(0, min(100, paddingMin))
        self.paddingMax = max(self.paddingMin, min(100, paddingMax))
        self.asciiMode = asciiMode
        self.customTables = Self.normalizeCustomTables(customTables)
        self.enablePureDownlink = enablePureDownlink
        self.multiplex = multiplex
        self.httpMask = httpMask
        self.tsumux = tsumux
        self.serverKey = serverKey.trimmingCharacters(in: .whitespacesAndNewlines)
        self.paddingRate = paddingRate.isFinite ? max(0, min(1, paddingRate)) : 0
        self.udp = udp
        self.httpht = httpht
        self.httphtHost = httphtHost.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    package static func isTsudokuKey(_ s: String) -> Bool {
        Data(tsudokuBase64URL: s.trimmingCharacters(in: .whitespacesAndNewlines))?.count == 32
    }

    private enum CodingKeys: String, CodingKey {
        case key
        case aeadMethod
        case paddingMin
        case paddingMax
        case asciiMode
        case customTables
        case enablePureDownlink
        case multiplex
        case httpMask
        case tsumux
        case serverKey
        case paddingRate
        case udp
        case httpht
        case httphtHost
    }

    package init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            key: try container.decode(String.self, forKey: .key),
            aeadMethod: try container.decodeIfPresent(SudokuAEADMethod.self, forKey: .aeadMethod) ?? .chacha20Poly1305,
            paddingMin: try container.decodeIfPresent(Int.self, forKey: .paddingMin) ?? 5,
            paddingMax: try container.decodeIfPresent(Int.self, forKey: .paddingMax) ?? 15,
            asciiMode: try container.decodeIfPresent(SudokuASCIIMode.self, forKey: .asciiMode) ?? .preferEntropy,
            customTables: try container.decodeIfPresent([String].self, forKey: .customTables) ?? [],
            enablePureDownlink: try container.decodeIfPresent(Bool.self, forKey: .enablePureDownlink) ?? true,
            multiplex: try container.decodeIfPresent(SudokuMultiplex.self, forKey: .multiplex) ?? .off,
            httpMask: try container.decodeIfPresent(SudokuHTTPMaskConfiguration.self, forKey: .httpMask) ?? .init(),
            tsumux: try container.decodeIfPresent(Bool.self, forKey: .tsumux) ?? false,
            serverKey: try container.decodeIfPresent(String.self, forKey: .serverKey) ?? "",
            paddingRate: try container.decodeIfPresent(Double.self, forKey: .paddingRate) ?? 0,
            udp: try container.decodeIfPresent(TsudokuUDP.self, forKey: .udp) ?? .on,
            httpht: try container.decodeIfPresent(Bool.self, forKey: .httpht) ?? false,
            httphtHost: try container.decodeIfPresent(String.self, forKey: .httphtHost) ?? ""
        )
    }

    package func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(key, forKey: .key)
        try container.encode(aeadMethod, forKey: .aeadMethod)
        try container.encode(paddingMin, forKey: .paddingMin)
        try container.encode(paddingMax, forKey: .paddingMax)
        try container.encode(asciiMode, forKey: .asciiMode)
        try container.encode(customTables, forKey: .customTables)
        try container.encode(enablePureDownlink, forKey: .enablePureDownlink)
        try container.encode(multiplex, forKey: .multiplex)
        try container.encode(httpMask, forKey: .httpMask)
        guard tsumux else { return }
        try container.encode(tsumux, forKey: .tsumux)
        try container.encode(serverKey, forKey: .serverKey)
        try container.encode(paddingRate, forKey: .paddingRate)
        try container.encode(udp, forKey: .udp)
        try container.encode(httpht, forKey: .httpht)
        try container.encode(httphtHost, forKey: .httphtHost)
    }

    /// Plural entries win when any is usable; otherwise the legacy single-table field is the fallback.
    package static func normalizeCustomTables(_ tables: [String], legacy: String = "", legacyFallback: Bool = true) -> [String] {
        var seen = Set<String>()
        var normalized: [String] = []
        for table in tables {
            let trimmed = table.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || !seen.insert(trimmed).inserted {
                continue
            }
            normalized.append(trimmed)
        }
        if normalized.isEmpty && legacyFallback {
            let trimmedLegacy = legacy.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedLegacy.isEmpty {
                normalized.append(trimmedLegacy)
            }
        }
        return normalized
    }
}
