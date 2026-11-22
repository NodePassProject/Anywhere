//
//  SetProxyModeIntent.swift
//  Anywhere
//
//  Created by NodePassProject on 11/3/26.
//

import AppIntents
import Foundation
import AnywhereCore
import AnywhereData

struct SetProxyModeIntent: AppIntent {
    static let title: LocalizedStringResource = "Set Mode"
    static let description = IntentDescription(
        "Sets the mode Anywhere runs in."
    )

    static var parameterSummary: some ParameterSummary {
        Summary("Set mode to \(\.$mode)")
    }

    @Parameter(title: "Mode", requestValueDialog: "Which mode?")
    var mode: ProxyModeOption

    @Dependency var settings: AppSettings

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        settings.proxyMode = mode.proxyMode
        return .result(dialog: "Switched to \(mode.proxyMode.title) Mode.")
    }
}
