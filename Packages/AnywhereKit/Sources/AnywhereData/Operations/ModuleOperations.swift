//
//  ModuleOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 10/9/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct ModuleOperations {
    package let moduleStore: ModuleStore
    package let routingExportScheduler: RoutingExportScheduler
    package let mitmExportScheduler: MITMExportScheduler

    // MARK: - Modules

    package func add(_ module: Module, routingSeeds: [UUID: String] = [:]) {
        moduleStore.add(module, routingSeeds: routingSeeds)
        exportAll()
    }

    @discardableResult
    package func addEmpty(name: String) -> Module {
        let module = Module(name: name)
        moduleStore.add(module)
        return module
    }

    package func remove(id: UUID) {
        moduleStore.remove(id: id)
        exportAll()
    }

    package func remove(atOffsets offsets: IndexSet) {
        moduleStore.remove(atOffsets: offsets)
        exportAll()
    }

    package func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        moduleStore.move(fromOffsets: source, toOffset: destination)
        exportAll()
    }

    package func rename(id: UUID, name: String) {
        moduleStore.rename(id: id, name: name)
        exportAll()
    }

    package func setEnabled(id: UUID, enabled: Bool) {
        moduleStore.setEnabled(id: id, enabled: enabled)
        exportAll()
    }

    // MARK: - Routing rule sets

    @discardableResult
    package func addRoutingRuleSet(name: String, to moduleId: UUID) -> ModuleRoutingRuleSet {
        let ruleSet = ModuleRoutingRuleSet(name: name)
        moduleStore.addRoutingRuleSet(ruleSet, to: moduleId)
        return ruleSet
    }

    package func updateRoutingRuleSet(_ ruleSetId: UUID, in moduleId: UUID, name: String? = nil, rules: [RoutingRule]? = nil) {
        moduleStore.updateRoutingRuleSet(ruleSetId, in: moduleId, name: name, rules: rules)
        routingExportScheduler.schedule()
    }

    package func removeRoutingRuleSets(atOffsets offsets: IndexSet, in moduleId: UUID) {
        moduleStore.removeRoutingRuleSets(atOffsets: offsets, in: moduleId)
        routingExportScheduler.schedule()
    }

    package func moveRoutingRuleSets(fromOffsets source: IndexSet, toOffset destination: Int, in moduleId: UUID) {
        moduleStore.moveRoutingRuleSets(fromOffsets: source, toOffset: destination, in: moduleId)
        routingExportScheduler.schedule()
    }

    package func setRoutingRuleSetAssignment(_ configurationId: String?, for ruleSetId: UUID) {
        moduleStore.setAssignment(configurationId, for: ruleSetId)
        routingExportScheduler.schedule()
    }

    // MARK: - MITM rule sets

    @discardableResult
    package func addMITMRuleSet(name: String, to moduleId: UUID) -> ModuleMITMRuleSet {
        let ruleSet = ModuleMITMRuleSet(name: name)
        moduleStore.addMITMRuleSet(ruleSet, to: moduleId)
        return ruleSet
    }

    package func updateMITMRuleSet(_ ruleSetId: UUID, in moduleId: UUID, domainSuffixes: [String], rules: [MITMRule]) {
        moduleStore.updateMITMRuleSet(ruleSetId, in: moduleId, domainSuffixes: domainSuffixes, rules: rules)
        mitmExportScheduler.schedule()
    }

    package func setMITMRuleSet(_ ruleSetId: UUID, in moduleId: UUID, enabled: Bool) {
        moduleStore.setMITMRuleSet(ruleSetId, in: moduleId, enabled: enabled)
        mitmExportScheduler.schedule()
    }

    package func setMITMParameterValue(in moduleId: UUID, name: String, value: String) {
        moduleStore.setMITMParameterValue(in: moduleId, name: name, value: value)
        mitmExportScheduler.schedule()
    }

    package func removeMITMRuleSets(atOffsets offsets: IndexSet, in moduleId: UUID) {
        moduleStore.removeMITMRuleSets(atOffsets: offsets, in: moduleId)
        mitmExportScheduler.schedule()
    }

    package func moveMITMRuleSets(fromOffsets source: IndexSet, toOffset destination: Int, in moduleId: UUID) {
        moduleStore.moveMITMRuleSets(fromOffsets: source, toOffset: destination, in: moduleId)
        mitmExportScheduler.schedule()
    }

    // MARK: - Import
    
    package static func makeModule(
        from body: String,
        fallbackName: String,
        subscriptionURL: URL? = nil
    ) throws -> (module: Module, routingSeeds: [UUID: String]) {
        let content = ModuleParser.parse(body)
        let name = content.name.isEmpty ? fallbackName : content.name
        let module = content.makeModule(name: name, subscriptionURL: subscriptionURL)
        try module.validateLimits()
        return (module, content.routingSeeds)
    }

    package static func fetchBody(from url: URL) async throws -> String {
        let (data, response) = try await URLSession.shared.data(from: url)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw ModuleImportError.invalidStatusCode(http.statusCode)
        }
        guard let body = String(data: data, encoding: .utf8) else {
            throw ModuleImportError.undecodableBody
        }
        return body
    }

    package static func fallbackName(for url: URL) -> String {
        let base = url.deletingPathExtension().lastPathComponent
        return base.isEmpty ? "Subscription" : base
    }

    // MARK: - Subscription Refresh

    @discardableResult
    package func refresh(id: UUID) async throws -> Module {
        guard let url = moduleStore.module(id: id)?.subscriptionURL else {
            throw ModuleImportError.missingSubscriptionURL
        }
        let body = try await Self.fetchBody(from: url)
        let content = ModuleParser.parse(body)
        guard let current = moduleStore.module(id: id) else {
            throw ModuleImportError.moduleRemoved
        }
        try content.makeModule(name: current.name, subscriptionURL: url).validateLimits()
        guard let updated = moduleStore.applyRefreshedContent(content, to: id) else {
            throw ModuleImportError.moduleRemoved
        }
        exportAll()
        return updated
    }

    private func exportAll() {
        routingExportScheduler.schedule()
        mitmExportScheduler.schedule()
    }
}
