//
//  QUICPolicy.swift
//  Anywhere
//
//  Created by NodePassProject on 5/23/26.
//

import Foundation

package nonisolated enum QUICPolicy: String, CaseIterable {
    case blocked
    case automatic
    case unblocked

    package var title: String {
        switch self {
        case .blocked: return String(localized: "Blocked", bundle: .module)
        case .automatic: return String(localized: "Automatic", bundle: .module)
        case .unblocked: return String(localized: "Unblocked", bundle: .module)
        }
    }
    
    package var blocksAllQUIC: Bool { self == .blocked }

    package func blocksQUIC(mitmListed: @autoclosure () -> Bool) -> Bool {
        switch self {
        case .blocked: return true
        case .automatic: return mitmListed()
        case .unblocked: return false
        }
    }

    package func blocksQUIC(isProxied: Bool) -> Bool {
        switch self {
        case .blocked: return true
        case .automatic: return isProxied
        case .unblocked: return false
        }
    }
}
