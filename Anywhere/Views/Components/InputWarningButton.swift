//
//  InputWarningButton.swift
//  Anywhere
//
//  Created by NodePassProject on 11/26/26.
//

import SwiftUI

struct InputWarningButton: View {
    let title: LocalizedStringKey
    let message: LocalizedStringKey

    @State private var isPresented = false

    var body: some View {
        Button(title, systemImage: "exclamationmark.triangle.fill") {
            isPresented = true
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.borderless)
        .tint(.orange)
        .alert(title, isPresented: $isPresented) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(message)
        }
    }
}
