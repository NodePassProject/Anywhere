//
//  TVRootView.swift
//  Anywhere
//
//  Created by NodePassProject on 8/27/26.
//

import SwiftUI
import AnywhereCore
import AnywhereData

private enum TVPage: Hashable {
    case launchpad
    case dashboard
    case toolbox
}

struct TVRootView: View {
    let container: AppContainer

    @State private var selectedPage = TVPage.launchpad

    var body: some View {
        TabView(selection: $selectedPage) {
            Tab("Launchpad", image: "anywhere.fill", value: TVPage.launchpad) {
                TVPageHost { TVLaunchpadViewController(container: container) }
                    .ignoresSafeArea()
            }
            Tab("Dashboard", systemImage: "rectangle.3.group.fill", value: TVPage.dashboard) {
                TVPageHost {
                    TVDashboardViewController(container: container) {
                        selectedPage = .launchpad
                    }
                }
                    .ignoresSafeArea()
            }
            Tab("Toolbox", systemImage: "latch.2.case.fill", value: TVPage.toolbox) {
                TVPageHost { TVToolboxViewController(container: container) }
                    .ignoresSafeArea()
            }
        }
        .tabViewStyle(.sidebarAdaptable)
    }
}

private struct TVPageHost: UIViewControllerRepresentable {
    let makeController: () -> UIViewController

    func makeUIViewController(context: Context) -> UIViewController {
        makeController()
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
