//
//  DiagnosisView.swift
//  Anywhere
//
//  Created by NodePassProject on 8/21/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct DiagnosisView: View {
    var body: some View {
        NavigationStack {
            List {
                NavigationLink {
                    RequestsView()
                } label: {
                    TextWithColorfulIcon(title: "Requests", systemName: "mail.fill", foregroundStyle: .white, backgroundStyle: .blue.gradient)
                }
                NavigationLink {
                    LogsView()
                } label: {
                    TextWithColorfulIcon(title: "Logs", systemName: "long.text.page.and.pencil.fill", foregroundStyle: .white, backgroundStyle: .blue.gradient)
                }
            }
            .navigationTitle("Diagnosis")
        }
    }
}
