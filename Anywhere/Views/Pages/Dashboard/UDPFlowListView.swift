//
//  UDPFlowListView.swift
//  Anywhere
//
//  Created by NodePassProject on 9/23/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

struct UDPFlowListView: View {
    var body: some View {
        ActivityListView(
            .udp,
            emptyTitle: "No UDP Flows",
            emptySystemImage: "arrow.left.and.right"
        )
        .navigationTitle("UDP Flows")
    }
}
