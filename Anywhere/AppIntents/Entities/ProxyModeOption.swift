//
//  ProxyModeOption.swift
//  Anywhere
//
//  Created by NodePassProject on 11/3/26.
//

import AppIntents
import Foundation
import AnywhereCore
import AnywhereData

nonisolated enum ProxyModeOption: String, AppEnum {
    case strictGlobal
    case global
    case routed
    case direct
    case strictDirect

    static let typeDisplayRepresentation = TypeDisplayRepresentation(name: "Mode")

    static let caseDisplayRepresentations: [ProxyModeOption: DisplayRepresentation] = [
        .strictGlobal: DisplayRepresentation(title: "Strict Global", image: .init(systemName: "chevron.right.2")),
        .global: DisplayRepresentation(title: "Global", image: .init(systemName: "chevron.right")),
        .routed: DisplayRepresentation(title: "Routed", image: .init(systemName: "arrow.trianglehead.branch")),
        .direct: DisplayRepresentation(title: "Direct", image: .init(systemName: "chevron.up")),
        .strictDirect: DisplayRepresentation(title: "Strict Direct", image: .init(systemName: "chevron.up.2")),
    ]

    var proxyMode: ProxyMode {
        switch self {
        case .strictGlobal: .strictGlobal
        case .global: .global
        case .routed: .routed
        case .direct: .direct
        case .strictDirect: .strictDirect
        }
    }
}
