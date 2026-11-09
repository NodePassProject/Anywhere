//
//  MITMMessageRewriter.swift
//  Anywhere
//
//  Created by NodePassProject on 6/4/26.
//

import Foundation
import AnywhereCore

package nonisolated protocol MITMMessageRewriter: AnyObject {
    func feed(_ data: Data) async -> Data
    func drainPendingClientBytes() -> Data
    func drainPendingServerBytes() -> Data
    var resolvedUpstream: (host: String, port: UInt16?)? { get }
}
