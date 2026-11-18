//
//  AnywhereApp.swift
//  Anywhere
//
//  Created by NodePassProject on 1/23/26.
//

import SwiftUI
import AppIntents
import AnywhereCore
import AnywhereData

@main
struct AnywhereApp: App {
    @State private var container: AppContainer
    @State private var operations: Operations
    @State private var settings: AppSettings
    @State private var voyagerStore = VoyagerStore()
    @State private var mitmCertificateController = MITMCertificateController()
    @State private var deepLinkManager = DeepLinkManager()

    init() {
        let container = AppContainer()
        container.start()
        let operations = Operations(container: container)

        let settings = AppSettings()
        settings.onTunnelBehaviorChange = { [weak tunnel = container.tunnel] in
            tunnel?.reconnect()
        }

        AppDependencyManager.shared.add(dependency: container)
        AppDependencyManager.shared.add(dependency: operations)
        AppDependencyManager.shared.add(dependency: settings)

        Task {
            await CloudSync.shared.start { keys in
                await operations.reload(keys)
            } onFetchCompleted: {
                await operations.cloudFetchDidComplete()
            }
        }

        _container = State(initialValue: container)
        _operations = State(initialValue: operations)
        _settings = State(initialValue: settings)
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .modifier(AppShortcutParametersSync())
                .dynamicTypeSize(...DynamicTypeSize.large)
                .environment(operations)
                .environment(container.appState)
                .environment(container.tunnel)
                .environment(container.selection)
                .environment(container.latency)
                .environment(container.stats)
                .environment(container.configurationStore)
                .environment(container.chainStore)
                .environment(container.groupStore)
                .environment(container.subscriptionStore)
                .environment(container.routingRuleSetStore)
                .environment(container.mitmRuleSetStore)
                .environment(container.moduleStore)
                .environment(container.certificateStore)
                .environment(settings)
                .environment(voyagerStore)
                .environment(mitmCertificateController)
                .environment(deepLinkManager)
        }
    }
}
