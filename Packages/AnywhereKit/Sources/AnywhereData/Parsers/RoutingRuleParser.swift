//
//  RoutingRuleParser.swift
//  Anywhere
//
//  Created by NodePassProject on 5/8/26.
//

import Foundation
import AnywhereCore

/// The initial route a rule-set file requests via its `routing` header.
package enum RuleSetImportRoute: Int {
    case `default` = 0
    case direct = 1
    case reject = 2
    
    package var assignmentId: String? {
        switch self {
        case .default: return nil
        case .direct: return "DIRECT"
        case .reject: return "REJECT"
        }
    }
}

/// Format: flat lines in any order — header lines (`<key> = <value>`,
/// case-insensitive key) and rule lines (`<type>, <value>`); `#` or `//`
/// start comments. Parsing never fails: an unrecognized header or invalid
/// rule line is dropped silently, so a partially-valid file still imports.
/// Full format reference: `Documentations/Routing.md`.
package enum RoutingRuleSetParser {
    package struct ParseResult {
        package var name: String
        package var rules: [RoutingRule]
        package var routing: RuleSetImportRoute
        package var iconLight: Data?
        package var iconDark: Data?
    }

    package static func parse(_ text: String) -> ParseResult {
        var name = ""
        var rules: [RoutingRule] = []
        var routing: RuleSetImportRoute = .default
        var iconLight: Data?
        var iconDark: Data?

        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            if line.hasPrefix("#") || line.hasPrefix("//") { continue }

            if let header = parseHeader(line) {
                switch header.key {
                case "name":
                    name = header.value
                case "routing":
                    if let code = Int(header.value), let value = RuleSetImportRoute(rawValue: code) {
                        routing = value
                    }
                case "icon-light":
                    iconLight = Data(iconBase64: header.value)
                case "icon-dark":
                    iconDark = Data(iconBase64: header.value)
                default:
                    break
                }
            } else if let rule = parseRuleLine(line) {
                rules.append(rule)
            }
        }

        return ParseResult(name: name, rules: rules, routing: routing, iconLight: iconLight, iconDark: iconDark)
    }

    private static let recognizedHeaders: Set<String> = ["name", "routing", "icon-light", "icon-dark"]

    private static func parseHeader(_ line: String) -> (key: String, value: String)? {
        guard let equal = line.firstIndex(of: "=") else { return nil }
        let key = line[line.startIndex..<equal]
            .trimmingCharacters(in: .whitespaces)
            .lowercased()
        guard recognizedHeaders.contains(key) else { return nil }
        let value = String(line[line.index(after: equal)...])
            .trimmingCharacters(in: .whitespaces)
        return (key, value)
    }

    private static func parseRuleLine(_ trimmed: String) -> RoutingRule? {
        guard let commaIndex = trimmed.firstIndex(of: ",") else { return nil }
        let prefix = trimmed[trimmed.startIndex..<commaIndex].trimmingCharacters(in: .whitespaces)
        let value = trimmed[trimmed.index(after: commaIndex)...].trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty else { return nil }

        guard let typeInt = Int(prefix), let type = RoutingRuleType(rawValue: typeInt) else { return nil }
        return RoutingRule(type: type, value: type.normalized(value))
    }
}
