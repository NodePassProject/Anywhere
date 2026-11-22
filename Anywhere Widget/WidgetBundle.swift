//
//  WidgetBundle.swift
//  Anywhere
//
//  Created by NodePassProject on 4/6/26.
//

import WidgetKit
import SwiftUI
import AnywhereCore

@main
struct AnywhereWidgetBundle: WidgetBundle {
    var body: some Widget {
        VPNToggleControl()
        GlobalModeToggleControl()
        DirectModeToggleControl()
    }
}
