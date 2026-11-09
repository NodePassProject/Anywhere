//
//  RuleSetIconView.swift
//  Anywhere
//
//  Created by NodePassProject on 8/18/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct RuleSetIconView: View {
    @Environment(\.colorScheme) private var colorScheme
    
    let iconLight: Data?
    let iconDark: Data?

    private var iconData: Data? {
        switch colorScheme {
        case .dark: iconDark ?? iconLight
        default: iconLight ?? iconDark
        }
    }

    var body: some View {
        if let icon = iconData, let image = UIImage(data: icon) {
            Image(uiImage: image)
                .interpolation(.high)
                .resizable()
                .scaledToFit()
                .frame(width: 30, height: 30)
                .clipShape(.rect(cornerRadius: 8))
        } else {
            Image(systemName: "list.bullet.rectangle")
                .foregroundStyle(.secondary)
                .frame(width: 30, height: 30)
        }
    }
}
