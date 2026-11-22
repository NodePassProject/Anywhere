//
//  DomainRouter.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Synchronization
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "DomainRouter")

package nonisolated final class DomainRouter: Sendable {

    // MARK: - Tier model
    
    fileprivate enum Tier: Int, CaseIterable {
        case adBlock = 0
        case builtIn = 1
        case user = 2
        case neutral = 3
        case bypass = 4
    }

    fileprivate struct RulePayload: Hashable, Sendable {
        var action: RouteTarget
        var entryIndex: UInt16
    }

    package enum Scope: Sendable {
        case allRules
        case adBlockOnly
    }

    package struct Match: Sendable {
        package let action: RouteTarget
        package let ruleSetName: String?
        package let isAdBlockReject: Bool

        package func honored(in scope: Scope?) -> Match? {
            switch scope {
            case .allRules: return self
            case .adBlockOnly: return isAdBlockReject ? self : nil
            case nil: return nil
            }
        }
    }

    fileprivate struct RoutingState: Sendable {
        var matcher = TieredRouteMatcher<RulePayload>(tierCount: Tier.allCases.count)
        var processRules = [[String: RulePayload]](repeating: [:], count: Tier.allCases.count)
        var hasProcessRules = false
        var configurationMap: [UUID: ProxyConfiguration] = [:]
        var ruleSetNames: [String] = []
        var adBlockRejectEntries: [Bool] = []
        var version: UInt64 = 1

        func match(resolving payload: RulePayload?) -> Match? {
            guard let payload else { return nil }
            let index = Int(payload.entryIndex)
            let name = index < ruleSetNames.count ? ruleSetNames[index] : nil
            return Match(
                action: payload.action,
                ruleSetName: (name?.isEmpty ?? true) ? nil : name,
                isAdBlockReject: index < adBlockRejectEntries.count && adBlockRejectEntries[index]
            )
        }

        // MARK: Streaming ingestion

        mutating func ingestConfigurations(_ slice: Data) throws(AnywhereError) {
            guard let configurations = try? JSONDecoder().decode([String: ProxyConfiguration].self, from: slice) else {
                throw AnywhereError.routing(.payloadCorrupted(.malformed))
            }
            for (key, configuration) in configurations {
                guard let configurationId = UUID(uuidString: key) else { continue }
                configurationMap[configurationId] = configuration
            }
        }

        mutating func reserveCIDRv4(tierIndex: Int, additionalPrefixes: Int) {
            matcher.tiers[tierIndex].reserveIPv4(additionalPrefixes: additionalPrefixes)
        }

        mutating func reserveCIDRv6(tierIndex: Int, additionalPrefixes: Int) {
            matcher.tiers[tierIndex].reserveIPv6(additionalPrefixes: additionalPrefixes)
        }

        mutating func ingestRule(tierIndex: Int, payload: RulePayload, type: RoutingRuleType,
                                 valueStart: Int, length: Int, base: UnsafeBufferPointer<UInt8>) {
            switch type {
            case .domainSuffix:
                matcher.tiers[tierIndex].collectSuffix(offset: valueStart, length: length, payload: payload)
            case .domainKeyword:
                matcher.tiers[tierIndex].insertKeyword(String(decoding: base[valueStart..<valueStart + length], as: UTF8.self), payload: payload)
            case .ipCIDR:
                if let parsed = RouteMatching.parseIPv4CIDR(String(decoding: base[valueStart..<valueStart + length], as: UTF8.self)) {
                    matcher.tiers[tierIndex].insertIPv4(network: parsed.network, prefixLen: parsed.prefixLen, payload: payload)
                }
            case .ipCIDR6:
                if let parsed = RouteMatching.parseIPv6CIDR(String(decoding: base[valueStart..<valueStart + length], as: UTF8.self)) {
                    matcher.tiers[tierIndex].insertIPv6(network: parsed.network, prefixLen: parsed.prefixLen, payload: payload)
                }
            case .processName:
                guard SourceProcessResolver.isSupported else { return }
                let name = String(decoding: base[valueStart..<valueStart + length], as: UTF8.self).lowercased()
                processRules[tierIndex][name] = payload
                hasProcessRules = true
            }
        }

        func matchProcess(_ process: TunnelRequestProcess) -> RulePayload? {
            let executableName = process.executableName.lowercased()
            let applicationName = process.applicationName?.lowercased()
            for rules in processRules where !rules.isEmpty {
                if let payload = rules[executableName] { return payload }
                if let applicationName, let payload = rules[applicationName] { return payload }
            }
            return nil
        }
    }

    private let routingState = Mutex(RoutingState())

    package var currentRulesVersion: UInt64 { routingState.withLock { $0.version } }

    // MARK: - Loading

    package func reset() {
        _ = replaceRoutingState(with: RoutingState())
    }

    package func loadRoutingConfiguration(scope: Scope) {
        let newState = Self.makeRoutingState(scope: scope)
        _ = replaceRoutingState(with: newState)
    }
    
    private func replaceRoutingState(with replacement: RoutingState) -> RoutingState {
        routingState.withLock { state in
            var displaced = replacement
            displaced.version = state.version &+ 1
            swap(&state, &displaced)
            return displaced
        }
    }

    package struct CompiledRouting: Sendable {
        package let scope: Scope
        fileprivate let state: RoutingState
    }

    @concurrent
    package func compileRoutingConfiguration(scope: Scope) async -> CompiledRouting {
        CompiledRouting(scope: scope, state: Self.makeRoutingState(scope: scope))
    }

    package func install(_ compiled: CompiledRouting) {
        _ = replaceRoutingState(with: compiled.state)
    }

    private static func makeRoutingState(scope: Scope) -> RoutingState {
        var state = RoutingState()
        guard let data = AWCore.getRoutingData() else { return state }

        do {
            let unresolvedEntries = try data.withUnsafeBytes { raw -> [Int] in
                let base = raw.bindMemory(to: UInt8.self)
                var reader = RoutingBinaryReader(bytes: base, data: data, scope: scope)
                try reader.run(state: &state)
                state.matcher.finalize(base: base)
                return reader.unresolvedEntries
            }
            for index in unresolvedEntries {
                let name = index < state.ruleSetNames.count ? state.ruleSetNames[index] : ""
                logger.warning(.routing, "Proxy not found", subject: name.isEmpty ? "#\(index)" : name)
            }
        } catch {
            logger.report(.routing, error: error)
            return RoutingState()
        }
        
        return state
    }

    // MARK: - Payload reader

    private struct RoutingBinaryReader {
        let bytes: UnsafeBufferPointer<UInt8>
        let data: Data
        let scope: Scope
        private var cursor = 0
        private var count: Int { bytes.count }
        
        private var version: RoutingBinaryFormat.Version = .v2
        private var legacyDefaultTargetId: UUID?
        package private(set) var unresolvedEntries: [Int] = []

        init(bytes: UnsafeBufferPointer<UInt8>, data: Data, scope: Scope) {
            self.bytes = bytes
            self.data = data
            self.scope = scope
        }

        mutating func run(state: inout RoutingState) throws(AnywhereError) {
            version = try readMagic()
            if version == .v1 {
                legacyDefaultTargetId = AWCore.getSelectedChainId() ?? AWCore.getSelectedConfigurationId()
            }

            let configLength = Int(try u32())
            let configStart = cursor
            try advance(configLength)
            if configLength > 0 {
                try state.ingestConfigurations(data.subdata(in: (data.startIndex + configStart)..<(data.startIndex + configStart + configLength)))
            }

            let entryCount = try u32()
            for entryIndex in 0..<entryCount {
                try readEntry(state: &state, entryIndex: UInt16(clamping: entryIndex))
            }
            
            if version == .v1 {
                state.ruleSetNames = []
            } else {
                state.ruleSetNames = try readNames(expectedCount: entryCount)
            }
        }

        private mutating func readNames(expectedCount: UInt32) throws(AnywhereError) -> [String] {
            let nameCount = try u32()
            guard nameCount == expectedCount else { throw AnywhereError.routing(.payloadCorrupted(.malformed)) }
            var names: [String] = []
            names.reserveCapacity(Int(nameCount))
            for _ in 0..<nameCount {
                let length = Int(try u16())
                guard cursor + length <= count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
                names.append(String(decoding: bytes[cursor..<cursor + length], as: UTF8.self))
                cursor += length
            }
            return names
        }

        private mutating func readEntry(state: inout RoutingState, entryIndex: UInt16) throws(AnywhereError) {
            let tier = try readTier()
            let action = try readAction(configurations: state.configurationMap)
            let isAdBlockReject = tier == .adBlock && action == .reject
            state.adBlockRejectEntries.append(isAdBlockReject)
            let isIncluded = switch scope {
            case .allRules: true
            case .adBlockOnly: isAdBlockReject
            }
            if isIncluded, case .proxy(let id) = action, state.configurationMap[id] == nil {
                unresolvedEntries.append(Int(entryIndex))
            }
            let payload = RulePayload(action: action, entryIndex: entryIndex)

            var remainingRules = try u32()
            let reserveHint = min(Int(remainingRules), count / 3)
            var reservedV4 = false
            var reservedV6 = false
            while remainingRules > 0 {
                let typeByte = try u8()
                let length = Int(try u16())
                let valueStart = cursor
                try advance(length)
                if isIncluded, let type = RoutingRuleType(rawValue: Int(typeByte)) {
                    if type == .ipCIDR, !reservedV4 {
                        state.reserveCIDRv4(tierIndex: Int(tier.rawValue), additionalPrefixes: reserveHint)
                        reservedV4 = true
                    } else if type == .ipCIDR6, !reservedV6 {
                        state.reserveCIDRv6(tierIndex: Int(tier.rawValue), additionalPrefixes: reserveHint)
                        reservedV6 = true
                    }
                    state.ingestRule(tierIndex: Int(tier.rawValue), payload: payload, type: type,
                                     valueStart: valueStart, length: length, base: bytes)
                }
                remainingRules -= 1
            }
        }

        private mutating func readTier() throws(AnywhereError) -> RoutingBinaryFormat.Tier {
            let raw = try u8()
            let tier: RoutingBinaryFormat.Tier? = switch version {
            case .v1: RoutingBinaryFormat.LegacyTier(rawValue: raw)?.current
            case .v2: RoutingBinaryFormat.Tier(rawValue: raw)
            }
            guard let tier else { throw AnywhereError.routing(.payloadCorrupted(.malformed)) }
            return tier
        }

        private mutating func readAction(configurations: [UUID: ProxyConfiguration]) throws(AnywhereError) -> RouteTarget {
            switch version {
            case .v1: return try readLegacyAction(configurations: configurations)
            case .v2: return try readCurrentAction()
            }
        }

        private mutating func readCurrentAction() throws(AnywhereError) -> RouteTarget {
            switch RoutingBinaryFormat.Action(rawValue: try u8()) {
            case .fallback: return .default
            case .defaultProxy: return .defaultProxy
            case .direct: return .direct
            case .reject: return .reject
            case .proxy: return .proxy(try readUUID())
            case nil: throw AnywhereError.routing(.payloadCorrupted(.malformed))
            }
        }
        
        private mutating func readLegacyAction(configurations: [UUID: ProxyConfiguration]) throws(AnywhereError) -> RouteTarget {
            guard let action = RoutingBinaryFormat.LegacyAction(rawValue: try u8()) else {
                throw AnywhereError.routing(.payloadCorrupted(.malformed))
            }
            switch action {
            case .direct: return .direct
            case .reject: return .reject
            case .proxy:
                let id = try readUUID()
                guard configurations[id] != nil, id != legacyDefaultTargetId else { return .default }
                return .proxy(id)
            }
        }

        // MARK: Primitives

        private mutating func readMagic() throws(AnywhereError) -> RoutingBinaryFormat.Version {
            let magic = RoutingBinaryFormat.magic
            guard cursor + magic.count <= count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
            let head = bytes[cursor..<cursor + magic.count]
            let version: RoutingBinaryFormat.Version
            if head.elementsEqual(magic) {
                version = .v2
            } else if head.elementsEqual(RoutingBinaryFormat.legacyMagic) {
                version = .v1
            } else {
                throw AnywhereError.routing(.payloadCorrupted(.badMagic))
            }
            cursor += magic.count
            return version
        }

        private mutating func u8() throws(AnywhereError) -> UInt8 {
            guard cursor < count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
            defer { cursor += 1 }
            return bytes[cursor]
        }

        private mutating func u16() throws(AnywhereError) -> UInt16 {
            guard cursor + 2 <= count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
            defer { cursor += 2 }
            return UInt16(bytes[cursor]) | (UInt16(bytes[cursor + 1]) << 8)
        }

        private mutating func u32() throws(AnywhereError) -> UInt32 {
            guard cursor + 4 <= count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
            defer { cursor += 4 }
            return UInt32(bytes[cursor]) | (UInt32(bytes[cursor + 1]) << 8) | (UInt32(bytes[cursor + 2]) << 16) | (UInt32(bytes[cursor + 3]) << 24)
        }

        private mutating func advance(_ n: Int) throws(AnywhereError) {
            guard n >= 0, cursor + n <= count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
            cursor += n
        }

        private mutating func readUUID() throws(AnywhereError) -> UUID {
            guard cursor + 16 <= count else { throw AnywhereError.routing(.payloadCorrupted(.truncated)) }
            let uuid = UUID(uuid: (
                bytes[cursor], bytes[cursor + 1], bytes[cursor + 2], bytes[cursor + 3],
                bytes[cursor + 4], bytes[cursor + 5], bytes[cursor + 6], bytes[cursor + 7],
                bytes[cursor + 8], bytes[cursor + 9], bytes[cursor + 10], bytes[cursor + 11],
                bytes[cursor + 12], bytes[cursor + 13], bytes[cursor + 14], bytes[cursor + 15])
            )
            cursor += 16
            return uuid
        }
    }

    // MARK: - Matching

    package var hasRules: Bool {
        routingState.withLock { $0.matcher.hasRules }
    }

    package func matchDomain(_ domain: String, scope: Scope?) -> Match? {
        guard scope != nil else { return nil }
        return matchDomainVersioned(domain).match?.honored(in: scope)
    }

    package func matchDomainVersioned(_ domain: String) -> (match: Match?, version: UInt64) {
        guard !domain.isEmpty else { return (nil, currentRulesVersion) }
        var lowered = RouteMatching.asciiLowercasedIfNeeded(domain)
        return routingState.withLock { state in
            let payload = lowered.withUTF8 { state.matcher.matchDomain(bytes: $0) }
            return (state.match(resolving: payload), state.version)
        }
    }

    package func matchIP(_ ip: String, scope: Scope?) -> Match? {
        guard scope != nil else { return nil }
        let match = routingState.withLock { state in
            let payload = state.matcher.matchIP(ip)
            return state.match(resolving: payload)
        }
        return match?.honored(in: scope)
    }

    package var hasProcessRules: Bool {
        routingState.withLock { $0.hasProcessRules }
    }

    package func matchProcess(_ process: TunnelRequestProcess, scope: Scope?) -> Match? {
        guard scope != nil else { return nil }
        let match: Match? = routingState.withLock { state in
            guard state.hasProcessRules else { return nil }
            return state.match(resolving: state.matchProcess(process))
        }
        return match?.honored(in: scope)
    }

    package func resolveConfiguration(action: RouteTarget) -> ProxyConfiguration? {
        switch action {
        case .default, .defaultProxy, .direct, .reject:
            return nil
        case .proxy(let id):
            return routingState.withLock { $0.configurationMap[id] }
        }
    }
}
