//
//  SelectionOperations.swift
//  Anywhere
//
//  Created by NodePassProject on 8/20/26.
//

import Foundation
import AnywhereCore

@MainActor
package struct SelectionOperations {
    package let proxySelection: ProxySelection

    package func select(_ configuration: ProxyConfiguration) {
        proxySelection.select(configuration)
    }

    package func selectChain(_ chain: ProxyChain, configurations: [ProxyConfiguration]) {
        proxySelection.selectChain(chain, configurations: configurations)
    }

    package func selectIfNone(_ configuration: ProxyConfiguration) {
        proxySelection.selectIfNone(configuration)
    }
}
