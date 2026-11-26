//
//  TVSettingsItem.swift
//  Anywhere
//
//  Created by NodePassProject on 11/24/26.
//

import UIKit

struct TVSettingsSection {
    let id: String?
    let title: String?
    let items: [TVSettingsItem]

    init(_ title: String? = nil, id: String? = nil, items: [TVSettingsItem]) {
        self.id = id
        self.title = title
        self.items = items
    }
}

extension TVSettingsSection {
    static func list(
        _ title: String? = nil,
        values: [String],
        addTitle: String,
        input: TVSettingsTextInput,
        add: @escaping (String) -> Void,
        remove: @escaping (String) -> Void
    ) -> TVSettingsSection {
        var seen = Set<String>()
        let items = values.filter { seen.insert($0).inserted }.map { value in
            TVSettingsItem.value(value, id: "value:\(value)") {
                remove(value)
            }
        }
        return TVSettingsSection(title, items: items + [
            .text(addTitle, id: "add", value: "", input: input, set: add),
        ])
    }
}

struct TVSettingsOption {
    let title: String
    let summary: String?
    let isSelected: Bool
    let select: () -> Void
}

struct TVSettingsTextInput {
    var placeholder: String?
    var keyboardType: UIKeyboardType = .default
    var isSecure = false
}

enum TVSettingsActionState {
    case idle
    case running
    case succeeded
}

enum TVSettingsAccessory {
    case none
    case disclosure
    case checkmark
    case activity
}

struct TVSettingsItem {
    enum Kind {
        case toggle(isOn: Bool, set: (Bool) -> Void)
        case choice(value: String?, options: [TVSettingsOption])
        case check(isSelected: Bool, select: () -> Void)
        case text(value: String, input: TVSettingsTextInput, set: (String) -> Void)
        case page(value: String?, make: () -> UIViewController)
        case action(state: TVSettingsActionState, perform: () -> Void)
        case value(String)
    }

    let id: String
    let title: String
    let symbol: String?
    let summary: String?
    let isEnabled: Bool
    let kind: Kind
    var delete: (() -> Void)?

    var valueText: String? {
        switch kind {
        case .toggle(let isOn, _):
            isOn ? String(localized: "On") : String(localized: "Off")
        case .choice(let value, _), .page(let value, _):
            value
        case .text(let value, let input, _):
            input.isSecure ? String(repeating: "•", count: value.count) : value
        case .value(let value):
            value
        case .check, .action:
            nil
        }
    }

    var accessory: TVSettingsAccessory {
        switch kind {
        case .choice, .text, .page:
            .disclosure
        case .check(let isSelected, _):
            isSelected ? .checkmark : .none
        case .action(let state, _):
            switch state {
            case .idle: .none
            case .running: .activity
            case .succeeded: .checkmark
            }
        case .toggle, .value:
            .none
        }
    }
}

extension TVSettingsItem {
    static func toggle(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        isOn: Bool,
        isEnabled: Bool = true,
        set: @escaping (Bool) -> Void
    ) -> TVSettingsItem {
        TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: isEnabled, kind: .toggle(isOn: isOn, set: set))
    }

    static func choice<Value: Hashable>(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        options: [(value: Value, title: String, summary: String?)],
        selection: Value,
        isEnabled: Bool = true,
        set: @escaping (Value) -> Void
    ) -> TVSettingsItem {
        let resolved = options.map { option in
            TVSettingsOption(
                title: option.title,
                summary: option.summary ?? summary,
                isSelected: option.value == selection,
                select: { set(option.value) }
            )
        }
        let value = options.first { $0.value == selection }?.title
        return TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: isEnabled, kind: .choice(value: value, options: resolved))
    }

    static func check(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        isSelected: Bool,
        isEnabled: Bool = true,
        select: @escaping () -> Void
    ) -> TVSettingsItem {
        TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: isEnabled, kind: .check(isSelected: isSelected, select: select))
    }

    static func text(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        value: String,
        input: TVSettingsTextInput = TVSettingsTextInput(),
        isEnabled: Bool = true,
        set: @escaping (String) -> Void
    ) -> TVSettingsItem {
        TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: isEnabled, kind: .text(value: value, input: input, set: set))
    }

    static func page(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        value: String? = nil,
        isEnabled: Bool = true,
        make: @escaping () -> UIViewController
    ) -> TVSettingsItem {
        TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: isEnabled, kind: .page(value: value, make: make))
    }

    static func action(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        state: TVSettingsActionState = .idle,
        isEnabled: Bool = true,
        perform: @escaping () -> Void
    ) -> TVSettingsItem {
        TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: isEnabled, kind: .action(state: state, perform: perform))
    }

    static func value(
        _ title: String,
        id: String? = nil,
        symbol: String? = nil,
        summary: String? = nil,
        value: String = "",
        delete: (() -> Void)? = nil
    ) -> TVSettingsItem {
        TVSettingsItem(id: id ?? title, title: title, symbol: symbol, summary: summary, isEnabled: true, kind: .value(value), delete: delete)
    }
}
