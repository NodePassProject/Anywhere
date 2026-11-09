//
//  WebSocketConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation

package nonisolated struct WebSocketConfiguration: Codable, Equatable, Hashable {
    package let host: String
    package let path: String
    package let headers: [String: String]
    package let maxEarlyData: Int
    package let earlyDataHeaderName: String
    package let heartbeatPeriod: UInt32

    package init(
        host: String,
        path: String = "/",
        headers: [String: String] = [:],
        maxEarlyData: Int = 0,
        earlyDataHeaderName: String = "Sec-WebSocket-Protocol",
        heartbeatPeriod: UInt32 = 0
    ) {
        self.host = host
        self.path = path
        self.headers = headers
        self.maxEarlyData = maxEarlyData
        self.earlyDataHeaderName = earlyDataHeaderName
        self.heartbeatPeriod = heartbeatPeriod
    }

    package var normalizedPath: String {
        if path.isEmpty { return "/" }
        return path.hasPrefix("/") ? path : "/" + path
    }

    package static func parse(from params: [String: String], serverAddress: String) -> WebSocketConfiguration? {
        let host = params["host"] ?? serverAddress
        let path = (params["path"] ?? "/").removingPercentEncoding ?? "/"
        let maxEarlyData = Int(params["ed"] ?? "0") ?? 0

        return WebSocketConfiguration(
            host: host,
            path: path,
            maxEarlyData: maxEarlyData
        )
    }
}
