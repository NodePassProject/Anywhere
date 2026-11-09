//
//  TunnelProviding.swift
//  Anywhere
//
//  Created by NodePassProject on 8/3/26.
//

import Foundation
import NetworkExtension
import AnywhereCore

package struct TunnelStartRequest {
    package var includeAllNetworks = false
    package var excludeLocalNetworks = true
    package var excludeAPNs = true
    package var excludeCellularServices = true
    package var excludeDeviceCommunication = true
    package var alwaysOn = false
}

@MainActor
package protocol TunnelProviding: AnyObject {
    var status: NEVPNStatus { get }
    func prepare() async
    func statusUpdates() -> AsyncStream<NEVPNStatus>
    func start(_ request: TunnelStartRequest) async throws
    func stop(disablingAlwaysOn: Bool) async
    func send(_ data: Data) async -> Data?
}
