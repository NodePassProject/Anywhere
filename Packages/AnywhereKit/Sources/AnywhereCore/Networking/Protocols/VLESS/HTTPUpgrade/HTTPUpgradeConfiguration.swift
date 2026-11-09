//
//  HTTPUpgradeConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation

package nonisolated struct HTTPUpgradeConfiguration: Codable, Equatable, Hashable {
    package let host: String
    package let path: String
    package let headers: [String: String]

    package init(
        host: String,
        path: String = "/",
        headers: [String: String] = [:]
    ) {
        self.host = host
        self.path = path
        self.headers = headers
    }

    package var normalizedPath: String {
        if path.isEmpty { return "/" }
        return path.hasPrefix("/") ? path : "/" + path
    }

    package static func parse(from params: [String: String], serverAddress: String) -> HTTPUpgradeConfiguration? {
        let host = params["host"] ?? serverAddress
        var path = (params["path"] ?? "/").removingPercentEncoding ?? "/"
        if !path.hasPrefix("/") {
            path = "/" + path
        }

        return HTTPUpgradeConfiguration(
            host: host,
            path: path
        )
    }
}
