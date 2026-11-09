//
//  FlowGauge.swift
//  Anywhere
//
//  Created by NodePassProject on 7/6/26.
//

import Foundation
import Synchronization

package nonisolated enum FlowGauge {
    private static let tcpTableCount = Atomic<Int>(0)
    private static let udpTableCount = Atomic<Int>(0)

    package static var tcpTable: Int { tcpTableCount.load(ordering: .relaxed) }
    package static var udpTable: Int { udpTableCount.load(ordering: .relaxed) }

    package static func publishTCPTable(_ count: Int) { tcpTableCount.store(count, ordering: .relaxed) }
    package static func publishUDPTable(_ count: Int) { udpTableCount.store(count, ordering: .relaxed) }
}
