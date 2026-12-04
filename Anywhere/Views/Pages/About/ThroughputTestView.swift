//
//  ThroughputTestView.swift
//  Anywhere
//
//  Created by NodePassProject on 12/3/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct ThroughputTestView: View {
    @Environment(TunnelController.self) private var tunnel
    @Environment(\.scenePhase) private var scenePhase

    @State private var model = ThroughputTestModel()
    @State private var failure: ThroughputTestModel.Failure?

    var body: some View {
        @Bindable var model = model
        Form {
            Section {
                Picker("Protocol", selection: $model.configuration.transport) {
                    Text("TCP").tag(ThroughputTestConfiguration.Transport.tcp)
                    Text("UDP").tag(ThroughputTestConfiguration.Transport.udp)
                }
                Picker("Direction", selection: $model.configuration.direction) {
                    Text("Upload").tag(ThroughputTestConfiguration.Direction.upload)
                    Text("Download").tag(ThroughputTestConfiguration.Direction.download)
                }
                Picker("Duration", selection: $model.configuration.duration) {
                    ForEach(ThroughputTestConfiguration.durations, id: \.self) { seconds in
                        Text(Duration.seconds(seconds).formatted(.units(allowed: [.seconds], width: .wide))).tag(seconds)
                    }
                }
                Picker("Streams", selection: $model.configuration.streams) {
                    ForEach(ThroughputTestConfiguration.streamCounts, id: \.self) { count in
                        Text(verbatim: "\(count)").tag(count)
                    }
                }
                if model.configuration.transport == .udp {
                    Picker("Target Bitrate", selection: $model.configuration.bitrate) {
                        ForEach(ThroughputTestConfiguration.bitrates, id: \.self) { bitrate in
                            if let bitrate {
                                Text(verbatim: Formatting.formatBitsPerSecond(Double(bitrate))).tag(Int?.some(bitrate))
                            } else {
                                Text("Unlimited").tag(Int?.none)
                            }
                        }
                    }
                    Picker("Packet Size", selection: $model.configuration.packetSize) {
                        ForEach(ThroughputTestConfiguration.packetSizes, id: \.self) { size in
                            Text(Self.byteCount(size)).tag(size)
                        }
                    }
                }
            }
            .disabled(model.isRunning)

            Section {
                if model.isRunning {
                    Button("Stop", role: .destructive) {
                        model.stop()
                    }
                } else {
                    Button("Start") {
                        model.start(using: tunnel)
                    }
                    .disabled(!tunnel.isTunnelActive)
                }
            } footer: {
                if !tunnel.isTunnelActive {
                    Text("Anywhere is not connected.")
                }
            }

            if model.isRunning || model.result != nil {
                Section {
                    if let result = model.result {
                        LabeledContent("Throughput") {
                            Text(verbatim: throughput)
                        }
                        if let packetLoss = result.packetLoss {
                            LabeledContent("Packet Loss") {
                                Text(packetLoss.formatted(.percent.precision(.fractionLength(2))))
                            }
                        }
                        if let packetSize = result.packetSize, packetSize != result.configuration.packetSize {
                            LabeledContent("Packet Size") {
                                Text(Self.byteCount(packetSize))
                            }
                        }
                    }
                    if model.isRunning {
                        VStack {
                            LabeledContent("Throughput") {
                                Text(verbatim: throughput)
                            }
                            ProgressView(value: model.progress)
                        }
                    }
                }
            }
        }
        .navigationTitle("Throughput Test")
        .onChange(of: model.failure) { _, failure in
            self.failure = failure
        }
        .alert("Error", isPresented: Binding(
            get: { failure != nil },
            set: { if !$0 { failure = nil } }
        ), presenting: failure) { _ in
            Button("OK", role: .cancel) {}
        } message: { failure in
            Text(Self.message(for: failure))
        }
        .onChange(of: model.isRunning) { _, isRunning in
            UIApplication.shared.isIdleTimerDisabled = isRunning
        }
        .onChange(of: tunnel.isTunnelActive) { _, isActive in
            if !isActive { model.stop() }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { model.stop() }
        }
        .onDisappear {
            model.stop()
            UIApplication.shared.isIdleTimerDisabled = false
        }
    }

    private var throughput: String {
        if let result = model.result { return Formatting.formatBitsPerSecond(result.bitsPerSecond) }
        return model.bitsPerSecond.map(Formatting.formatBitsPerSecond) ?? "—"
    }

    private static func byteCount(_ count: Int) -> String {
        Int64(count).formatted(.byteCount(style: .memory, allowedUnits: .bytes))
    }

    private static func message(for failure: ThroughputTestModel.Failure) -> LocalizedStringKey {
        switch failure {
        case .noResponse: "Anywhere didn't respond in time."
        case .unreachable: "The test server could not be reached through the tunnel."
        }
    }
}
