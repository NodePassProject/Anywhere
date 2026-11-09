//
//  AppState.swift
//  Anywhere
//
//  Created by NodePassProject on 8/3/26.
//

import Foundation
import Observation
import AnywhereCore

@MainActor
@Observable
package final class AppState {
    package var orphanedRuleSetNames: [String] = []
}
