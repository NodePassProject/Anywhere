//
//  ProxyConfiguration+Tsudoku.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import Foundation

nonisolated extension ProxyConfiguration {
    package var sudokuTsumux: Bool {
        if case .sudoku(let configuration) = outbound { return configuration.tsumux }
        return false
    }

    package var sudokuTsumuxOverUDP: Bool {
        guard case .sudoku(let configuration) = outbound, configuration.tsumux, configuration.udp == .force else { return false }
        return !configuration.httpht || configuration.httphtHost.lowercased().hasPrefix("https://")
    }

    static func parseTsudoku(url: String) throws -> ProxyConfiguration {
        func invalid(_ why: String) -> Error { AnywhereError.parse(.invalidURL("sudoku link: \(why)")) }
        var link = url
        if let q = link.firstIndex(of: "?") {
            let end = link.lastIndex(of: "#").flatMap { $0 > q ? $0 : nil } ?? link.endIndex
            link.replaceSubrange(q..<end, with: link[q..<end].replacingOccurrences(of: "+", with: "%20"))
        }
        let body = try splitLinkBody(link, scheme: "sudoku://", label: "sudoku")
        let keys = body.userInfo.split(separator: ":", maxSplits: 1).map { $0.removingPercentEncoding ?? String($0) }
        guard keys.count == 2 else { throw invalid("not sudoku://SERVER-KEY:PRIVATE-KEY@HOST:PORT") }

        func value(_ name: String) -> Any? {
            guard let raw = body.firstParameters[name] else { return nil }
            return (try? JSONSerialization.jsonObject(with: Data(raw.utf8), options: .fragmentsAllowed)) ?? raw
        }
        var paddingRate = 0.0
        if let v = value("padding-rate") {
            guard let n = v as? NSNumber, (0...1).contains(n.doubleValue) else { throw invalid("padding-rate is not in [0, 1]") }
            paddingRate = n.doubleValue
        }
        var udp = TsudokuUDP.on
        if let v = value("udp") {
            guard let s = v as? String, let u = TsudokuUDP(rawValue: s) else { throw invalid(#"udp is not "off", "on" or "force""#) }
            udp = u
        }
        var httpht = false, httphtHost = ""
        if let v = value("httpht") {
            guard let o = v as? [String: Any], (o["enable"] ?? false) is Bool, (o["host"] ?? "") is String else {
                throw invalid(#"httpht is not {"enable":…,"host":…}"#)
            }
            httpht = o["enable"] as? Bool ?? false
            httphtHost = o["host"] as? String ?? ""
        }
        _ = try TsudokuClient(serverKey: keys[0], privateKey: keys[1], paddingRate: paddingRate)

        return ProxyConfiguration(
            name: body.fragment ?? body.host,
            serverAddress: body.host,
            serverPort: body.port,
            outbound: .sudoku(SudokuConfiguration(
                key: keys[1], tsumux: true, serverKey: keys[0], paddingRate: paddingRate,
                udp: udp, httpht: httpht, httphtHost: httphtHost
            ))
        )
    }

    func toTsudokuURLString(_ c: SudokuConfiguration) -> String {
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        func escape(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: unreserved) ?? s }

        var query: [String] = []
        if !c.httphtHost.isEmpty || c.httpht {
            var o: [String: Any] = [:]
            if c.httpht { o["enable"] = true }
            if !c.httphtHost.isEmpty { o["host"] = c.httphtHost }
            if let json = try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes]) {
                query.append("httpht=" + escape(String(decoding: json, as: UTF8.self)).replacingOccurrences(of: "%20", with: "+"))
            }
        }
        if c.paddingRate != 0 { query.append("padding-rate=\(c.paddingRate)") }
        if c.udp != .on { query.append("udp=" + c.udp.rawValue) }

        let host = serverAddress.contains(":") ? "[\(serverAddress)]" : serverAddress
        let fragment = name.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? name
        return "sudoku://\(escape(c.serverKey)):\(escape(c.key))@\(host):\(serverPort)"
            + (query.isEmpty ? "" : "?" + query.joined(separator: "&")) + "#" + fragment
    }
}
