//
//  CountryBypassCatalog.swift
//  Anywhere
//
//  Created by NodePassProject on 3/30/26.
//

import Foundation
import AnywhereCore

package nonisolated struct CountryBypassCatalog {
    package let supportedCountryCodes: [String]
    private let languageToCountry: [String: String]

    package static let shared = load()

    package func suggestedCountryCode(for locale: Locale = .current) -> String? {
        guard let languageCode = locale.language.languageCode?.identifier else {
            return nil
        }
        return languageToCountry[languageCode]
    }

    package func rules(for countryCode: String) -> [RoutingRule] {
        RoutingRulesDatabase.shared.loadRules(for: countryCode)
    }

    private static func load() -> CountryBypassCatalog {
        CountryBypassCatalog(
            supportedCountryCodes: RoutingRulesDatabase.shared.loadStringArray("supportedCountryCodes"),
            languageToCountry: RoutingRulesDatabase.shared.loadStringDictionary("languageToCountry")
        )
    }
}
