//
//  GatewayMITMProfileServer.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation
import AnywhereIP
import AnywhereCore

nonisolated private let logger = AnywhereLogger(category: "GatewayMITMProfileServer")

package nonisolated struct GatewayMITMProfileServer: Sendable {
    package static let port: UInt16 = 80
    package static let address = SourcePolicy.ipv4Address(TunnelAddress.gatewayDNS)

    private static let requestLimit = 8192
    private static let timeout: TimeInterval = 10
    private static let headerTerminator = Data("\r\n\r\n".utf8)

    private let certificateStore: MITMCertificateStore

    package init(certificateStore: MITMCertificateStore) {
        self.certificateStore = certificateStore
    }

    package static func serves(_ destination: IPEndpoint) -> Bool {
        destination.port == port && destination.address == address
    }

    package func serve(_ stream: AnywhereIP.Stream) async {
        let watchdog = Task {
            try await Task.sleep(seconds: Self.timeout, precision: .relaxed)
            stream.cancel()
        }
        defer { watchdog.cancel() }

        guard let request = await readRequest(from: stream) else {
            stream.cancel()
            return
        }
        let response = response(to: request)
        logger.info(.gateway, "\(request.method) \(request.path) from \(stream.source.address) answered \(response.status)")
        do {
            try await stream.send(response.serialized(includingBody: request.method != "HEAD"))
            stream.finishSending()
            try await stream.waitUntilAcknowledged()
        } catch {}
        stream.close(discardingReceived: true)
    }

    // MARK: - Request

    private struct Request {
        let method: String
        let path: String
    }

    private func readRequest(from stream: AnywhereIP.Stream) async -> Request? {
        var buffer = Data()
        while buffer.count < Self.requestLimit {
            guard let chunk = try? await stream.receive() else { return nil }
            stream.didConsume(chunk.count)
            buffer.append(chunk)
            guard let terminator = buffer.range(of: Self.headerTerminator) else { continue }
            let head = String(decoding: buffer[buffer.startIndex..<terminator.lowerBound], as: UTF8.self)
            let requestLine = head.split(separator: "\r\n", maxSplits: 1).first ?? ""
            let parts = requestLine.split(separator: " ")
            guard parts.count == 3 else { return nil }
            let path = parts[1].split(separator: "?", maxSplits: 1).first.map(String.init) ?? "/"
            return Request(method: String(parts[0]), path: path)
        }
        return nil
    }

    // MARK: - Response

    private struct Response {
        let status: Int
        let reason: String
        var contentType = "text/plain; charset=utf-8"
        var fileName: String?
        let body: Data

        func serialized(includingBody: Bool) -> Data {
            var head = "HTTP/1.1 \(status) \(reason)\r\n"
            head += "Content-Type: \(contentType)\r\n"
            head += "Content-Length: \(body.count)\r\n"
            if let fileName {
                head += "Content-Disposition: attachment; filename=\"\(fileName)\"\r\n"
            }
            head += "Cache-Control: no-store\r\n"
            head += "Connection: close\r\n\r\n"
            var data = Data(head.utf8)
            if includingBody {
                data.append(body)
            }
            return data
        }

        static func plain(_ status: Int, _ reason: String) -> Response {
            Response(status: status, reason: reason, body: Data("\(status) \(reason)\n".utf8))
        }
    }

    private func response(to request: Request) -> Response {
        guard request.method == "GET" || request.method == "HEAD" else {
            return .plain(405, "Method Not Allowed")
        }
        switch request.path {
        case "/":
            guard let profile = certificateStore.exportMobileConfig() else {
                return .plain(503, "Service Unavailable")
            }
            return Response(
                status: 200,
                reason: "OK",
                contentType: "application/x-apple-aspen-config",
                fileName: "AnywhereRootCertificate.mobileconfig",
                body: profile
            )
        case "/certificate":
            guard let certificate = certificateStore.exportCertificateDER() else {
                return .plain(503, "Service Unavailable")
            }
            return Response(
                status: 200,
                reason: "OK",
                contentType: "application/x-x509-ca-cert",
                fileName: "AnywhereRootCertificate.cer",
                body: certificate
            )
        default:
            return .plain(404, "Not Found")
        }
    }
}
