//
//  GRPCConfiguration.swift
//  Anywhere
//
//  Created by NodePassProject on 4/23/26.
//

import Foundation

package nonisolated struct GRPCConfiguration: Codable, Equatable, Hashable {
    package static let defaultServiceName = "xray.transport.internet.grpc.encoding.GRPCService"

    package let serviceName: String
    package let authority: String
    package let multiMode: Bool
    package let userAgent: String
    package let initialWindowsSize: Int
    package let idleTimeout: Int
    package let healthCheckTimeout: Int
    package let permitWithoutStream: Bool

    package init(
        serviceName: String = "",
        authority: String = "",
        multiMode: Bool = false,
        userAgent: String = "",
        initialWindowsSize: Int = 0,
        idleTimeout: Int = 0,
        healthCheckTimeout: Int = 0,
        permitWithoutStream: Bool = false
    ) {
        self.serviceName = serviceName
        self.authority = authority
        self.multiMode = multiMode
        self.userAgent = userAgent
        self.initialWindowsSize = initialWindowsSize
        self.idleTimeout = idleTimeout
        self.healthCheckTimeout = healthCheckTimeout
        self.permitWithoutStream = permitWithoutStream
    }

    package static func parse(from params: [String: String]) -> GRPCConfiguration? {
        let serviceName = params["serviceName"] ?? ""
        let authority = params["authority"] ?? ""
        let mode = (params["mode"] ?? "gun").lowercased()
        let multiMode = (mode == "multi")
        let userAgent = params["userAgent"] ?? ""

        let initialWindowsSize = params["initial_windows_size"].flatMap { Int($0) } ?? 0
        let idleTimeout = params["idle_timeout"].flatMap { Int($0) } ?? 0
        let healthCheckTimeout = params["health_check_timeout"].flatMap { Int($0) } ?? 0
        let permitWithoutStream = params["permit_without_stream"].map { $0 != "false" && $0 != "0" } ?? false

        return GRPCConfiguration(
            serviceName: serviceName,
            authority: authority,
            multiMode: multiMode,
            userAgent: userAgent,
            initialWindowsSize: initialWindowsSize,
            idleTimeout: idleTimeout,
            healthCheckTimeout: healthCheckTimeout,
            permitWithoutStream: permitWithoutStream
        )
    }

    // MARK: - Path resolution

    package func resolvedAuthority(tlsServerName: String?, realityServerName: String?, serverAddress: String) -> String {
        if !authority.isEmpty { return authority }
        if let tlsServerName, !tlsServerName.isEmpty { return tlsServerName }
        if let realityServerName, !realityServerName.isEmpty { return realityServerName }
        return serverAddress
    }

    package func resolvedPath() -> String {
        let name = serviceName.isEmpty ? Self.defaultServiceName : serviceName
        if !name.hasPrefix("/") {
            let stream = multiMode ? "TunMulti" : "Tun"
            return "/\(urlPathEscape(name))/\(stream)"
        }
        let lastSlashIndex = name.range(of: "/", options: .backwards)?.lowerBound ?? name.startIndex
        let serviceRawStart = name.index(after: name.startIndex)
        let serviceRaw = String(name[serviceRawStart..<lastSlashIndex])
        let streamEnd = name.endIndex
        let endingPath = String(name[name.index(after: lastSlashIndex)..<streamEnd])

        let servicePart = serviceRaw
            .split(separator: "/", omittingEmptySubsequences: false)
            .map { urlPathEscape(String($0)) }
            .joined(separator: "/")

        let streamName: String
        let parts = endingPath.split(separator: "|", omittingEmptySubsequences: false).map { String($0) }
        if multiMode {
            streamName = parts.count >= 2 ? parts[1] : parts[0]
        } else {
            streamName = parts[0]
        }

        let prefix = servicePart.isEmpty ? "" : "/\(servicePart)"
        return "\(prefix)/\(urlPathEscape(streamName))"
    }

    private func urlPathEscape(_ value: String) -> String {
        return value.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? value
    }
}
