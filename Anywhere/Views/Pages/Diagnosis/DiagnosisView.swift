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
                Section {
                    NavigationLink {
                        ActivityMonitorView()
                    } label: {
                        TextWithColorfulIcon(title: "Activity Monitor", systemName: "waveform.path.ecg", foregroundStyle: .green.gradient, backgroundStyle: .black.gradient)
                    }
                }
                Section {
                    NavigationLink {
                        ThroughputTestView()
                    } label: {
                        TextWithColorfulIcon(title: "Throughput Test", systemName: "speedometer", foregroundStyle: .white, backgroundStyle: .blue.gradient)
                    }
                }
            }
            .navigationTitle("Diagnosis")
        }
    }
}
