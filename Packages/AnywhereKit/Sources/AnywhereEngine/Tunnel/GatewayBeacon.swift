//
//  GatewayBeacon.swift
//  Anywhere
//
//  Created by NodePassProject on 11/23/26.
//

import Foundation
import AnywhereCore

package nonisolated enum GatewayBeacon {
    package static let domain = "gateway.anywhere.invalid"
    package static let recordType: UInt16 = 16
    package static let token = "anywhere-gateway"

    private static let recordData: [UInt8] = [UInt8(token.utf8.count)] + Array(token.utf8)

    // MARK: - Gateway

    package static func matches(domain: String, qtype: UInt16) -> Bool {
        qtype == recordType && domain == Self.domain
    }

    package static func answer(to query: UnsafeBufferPointer<UInt8>) -> Data? {
        DNSPacket.generateResponse(
            query: query,
            record: recordData,
            qtype: recordType,
            ttl: TunnelConstants.gatewayBeaconAnswerTTL
        )
    }

    // MARK: - Device

    package static func confirms(_ response: Data, id: UInt16) -> Bool? {
        do {
            let records = try DNSMessage.parseRecords(response, expectedID: id, type: recordType)
            return records.contains { $0.rdata.elementsEqual(recordData) }
        } catch DNSMessage.ParseFailure.identifierMismatch {
            return nil
        } catch {
            return false
        }
    }

    package static func probe() async -> Bool {
        let id = UInt16.random(in: UInt16.min...UInt16.max)
        guard let query = DNSMessage.makeQuery(domain: domain, type: recordType, id: id) else { return false }

        let transport = UDPTransport(host: TunnelAddress.gatewayDNS, port: 53)
        defer { transport.cancel() }

        do {
            return try await withDialDeadline(TunnelConstants.gatewayBeaconTimeout) {
                transport.cancel()
            } error: {
                CancellationError()
            } operation: {
                try await transport.connect()
                try await transport.send(query)
                let retry = Task {
                    try await Task.sleep(for: TunnelConstants.gatewayBeaconRetryDelay)
                    try await transport.send(query)
                }
                defer { retry.cancel() }
                while true {
                    if let confirmed = confirms(try await transport.receive(), id: id) {
                        return confirmed
                    }
                }
            }
        } catch {
            return false
        }
    }
}
