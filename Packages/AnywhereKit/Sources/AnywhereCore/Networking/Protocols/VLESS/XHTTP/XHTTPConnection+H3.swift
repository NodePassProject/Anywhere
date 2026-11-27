//
//  XHTTPConnection+H3.swift
//  Anywhere
//
//  Created by NodePassProject on 5/26/26.
//

import Foundation
import Synchronization

extension XHTTPConnection {

    // MARK: Setup

    package func performH3Setup() async throws {
        guard let multiplexer = h3Multiplexer else {
            throw AnywhereError.proxy(.xhttp, .handshakeFailed(detail: "H3 setup without a multiplexer"))
        }

        switch role {
        case .downloadOnly:
            try await setupH3Download(multiplexer: multiplexer)

        case .uploadOnly:
            if mode == .streamUp {
                try await openH3UploadStream(multiplexer: multiplexer)
            }

        case .combined:
            switch mode {
            case .streamOne:
                let stream = XHTTPH3RequestStream(multiplexer: multiplexer, waitsForStreamCredit: true)
                state.withLock { $0.h3Download = stream }
                let headers = h3RequestHeaderBlock(method: "POST", includeMeta: false)
                do {
                    try await stream.sendRequest(headerBlock: headers, endStream: false)
                } catch {
                    throw error.traced(LogScope(.xhttp), "H3 stream-one request")
                }

            case .streamUp:
                try await setupH3Download(multiplexer: multiplexer)
                try await openH3UploadStream(multiplexer: multiplexer)

            default:
                try await setupH3Download(multiplexer: multiplexer)
            }
        }
    }

    private func openH3UploadStream(multiplexer: HTTP3Multiplexer) async throws {
        let upload = XHTTPH3RequestStream(multiplexer: multiplexer, waitsForStreamCredit: true)
        state.withLock { $0.h3Upload = upload }
        xmuxLease?.noteRequest()
        let headers = h3UploadHeaderBlock(seq: nil, contentLength: nil)
        do {
            try await upload.sendRequest(headerBlock: headers, endStream: false)
        } catch {
            throw error.traced(LogScope(.xhttp), "H3 upload stream open")
        }
    }

    private func setupH3Download(multiplexer: HTTP3Multiplexer) async throws {
        let stream = XHTTPH3RequestStream(multiplexer: multiplexer, waitsForStreamCredit: true)
        state.withLock { $0.h3Download = stream }
        xmuxLease?.noteRequest()
        let headers = h3RequestHeaderBlock(method: "GET", includeMeta: true)

        do {
            try await stream.sendRequest(headerBlock: headers, endStream: true)
        } catch {
            throw error.traced(LogScope(.xhttp), "H3 download request")
        }
        let status: Int
        do {
            status = try await stream.awaitResponseStatus()
        } catch {
            throw error.traced(LogScope(.xhttp), "H3 download")
        }
        guard (200...299).contains(status) else {
            throw AnywhereError.proxy(.xhttp, .handshakeFailed(detail: "H3 download rejected: status \(status)"))
        }
    }

    // MARK: Send (packet-up)

    package func sendH3PacketUp(data: Data) async throws {
        guard let multiplexer = h3Multiplexer, state.withLock({ $0.phase != .cancelled }) else {
            throw AnywhereError.proxy(.xhttp, .connectionClosed(detail: nil))
        }
        let seq = state.withLock { state -> Int64 in let s = state.nextSeq; state.nextSeq += 1; return s }
        xmuxLease?.noteRequest()

        let dataFields = uplinkDataFields(for: data)
        let bodyInHeaders = !dataFields.isEmpty
        let bodyLength = bodyInHeaders ? 0 : data.count
        let stream = XHTTPH3RequestStream(multiplexer: multiplexer, waitsForStreamCredit: true)
        let registered: Bool = state.withLock { state in
            guard state.phase != .cancelled else { return false }
            state.h3PendingPost = stream
            return true
        }
        guard registered else {
            throw AnywhereError.proxy(.xhttp, .connectionClosed(detail: nil))
        }
        defer { state.withLock { if $0.h3PendingPost === stream { $0.h3PendingPost = nil } } }
        let headers = h3UploadHeaderBlock(seq: seq, contentLength: bodyLength, uplinkData: dataFields)

        if !bodyInHeaders, !data.isEmpty {
            do {
                try await stream.sendRequest(headerBlock: headers, endStream: false)
                try await stream.sendBody(data, fin: true)
            } catch {
                stream.close()
                throw error
            }
            stream.drainResponse()
        } else {
            do {
                try await stream.sendRequest(headerBlock: headers, endStream: true)
            } catch {
                stream.close()
                throw error
            }
            stream.drainResponse()
        }
        Task { [weak self] in
            guard let status = try? await stream.awaitResponseStatus(), status != 200 else { return }
            _ = self?.failUpload("status \(status)")
        }
    }

    // MARK: Receive

    package func receiveH3Data() async throws -> Data? {
        guard let stream = state.withLock({ $0.h3Download }) else {
            return nil
        }
        do {
            guard let data = try await stream.receive() else {
                state.withLock { _ = $0.transition(to: .halfClosed) }
                return nil
            }
            return data
        } catch {
            state.withLock { _ = $0.transition(to: .halfClosed) }
            throw error
        }
    }

    // MARK: Header construction (QPACK)

    package func h3RequestHeaderBlock(method: String, includeMeta: Bool) -> Data {
        var path = configuration.normalizedPath
        if includeMeta, !sessionId.isEmpty, configuration.sessionIDPlacement == .path {
            path = appendToPath(path, sessionId)
        }
        var queryParts: [String] = []
        let configQuery = configuration.normalizedQuery
        if !configQuery.isEmpty { queryParts.append(configQuery) }
        if includeMeta, !sessionId.isEmpty, configuration.sessionIDPlacement == .query {
            queryParts.append("\(configuration.normalizedSessionIDKey)=\(sessionId)")
        }
        if configuration.xPaddingObfsMode, configuration.xPaddingPlacement == .query {
            queryParts.append("\(configuration.xPaddingKey)=\(configuration.generatePadding())")
        }
        if !queryParts.isEmpty { path += "?" + queryParts.joined(separator: "&") }

        var headers = h3CommonHeaders()
        if method != "GET", !configuration.noGRPCHeader {
            headers.append((name: "content-type", value: "application/grpc"))
        }
        if includeMeta { h3AppendSessionMeta(to: &headers) }

        return QPACKEncoder.encodeRequestHeaders(
            method: method, authority: configuration.host, path: path, extraHeaders: headers
        )
    }

    package func h3UploadHeaderBlock(seq: Int64?, contentLength: Int?, uplinkData: [UplinkDataField] = []) -> Data {
        var path = configuration.normalizedPath
        if !sessionId.isEmpty, configuration.sessionIDPlacement == .path {
            path = appendToPath(path, sessionId)
        }
        if let seq, configuration.seqPlacement == .path {
            path = appendToPath(path, "\(seq)")
        }
        var queryParts: [String] = []
        let configQuery = configuration.normalizedQuery
        if !configQuery.isEmpty { queryParts.append(configQuery) }
        if !sessionId.isEmpty, configuration.sessionIDPlacement == .query {
            queryParts.append("\(configuration.normalizedSessionIDKey)=\(sessionId)")
        }
        if let seq, configuration.seqPlacement == .query {
            queryParts.append("\(configuration.normalizedSeqKey)=\(seq)")
        }
        if configuration.xPaddingObfsMode, configuration.xPaddingPlacement == .query {
            queryParts.append("\(configuration.xPaddingKey)=\(configuration.generatePadding())")
        }
        if !queryParts.isEmpty { path += "?" + queryParts.joined(separator: "&") }

        var headers = h3CommonHeaders()
        if seq == nil, !configuration.noGRPCHeader {
            headers.append((name: "content-type", value: "application/grpc"))
        }
        if let contentLength {
            headers.append((name: "content-length", value: "\(contentLength)"))
        }
        h3AppendSessionMeta(to: &headers)
        if let seq { h3AppendSeqMeta(to: &headers, seq: seq) }

        for field in uplinkData {
            switch field {
            case .header(let name, let value): headers.append((name: name.lowercased(), value: value))
            case .cookie(let pair):            headers.append((name: "cookie", value: pair))
            }
        }

        return QPACKEncoder.encodeRequestHeaders(
            method: configuration.uplinkHTTPMethod, authority: configuration.host, path: path, extraHeaders: headers
        )
    }

    private func h3CommonHeaders() -> [(name: String, value: String)] {
        var headers: [(name: String, value: String)] = []

        let userAgent = configuration.headers["User-Agent"] ?? ProxyUserAgent.default
        headers.append((name: "user-agent", value: userAgent))

        let padding = configuration.generatePadding()
        let paddingPath = configuration.normalizedPath
        if !configuration.xPaddingObfsMode {
            headers.append(
                (
                    name: "referer",
                    value: "https://\(configuration.host)\(paddingPath)?x_padding=\(padding)"
                )
            )
        } else {
            switch configuration.xPaddingPlacement {
            case .header:
                headers.append((name: configuration.xPaddingHeader.lowercased(), value: padding))
            case .queryInHeader:
                headers.append(
                    (
                        name: configuration.xPaddingHeader.lowercased(),
                        value: "https://\(configuration.host)\(paddingPath)?\(configuration.xPaddingKey)=\(padding)"
                    )
                )
            case .cookie:
                headers.append((name: "cookie", value: "\(configuration.xPaddingKey)=\(padding)"))
            default:
                break
            }
        }

        let forbidden: Set<String> = [
            "host", "connection", "proxy-connection", "transfer-encoding",
            "upgrade", "keep-alive", "content-length", "user-agent"
        ]
        for (key, value) in configuration.headers {
            let lowercasedKey = key.lowercased()
            if forbidden.contains(lowercasedKey) { continue }
            headers.append((name: lowercasedKey, value: value))
        }
        return headers
    }

    private func h3AppendSessionMeta(to headers: inout [(name: String, value: String)]) {
        guard !sessionId.isEmpty else { return }
        switch configuration.sessionIDPlacement {
        case .header:
            headers.append((name: configuration.normalizedSessionIDKey.lowercased(), value: sessionId))
        case .cookie:
            headers.append((name: "cookie", value: "\(configuration.normalizedSessionIDKey)=\(sessionId)"))
        default:
            break
        }
    }

    private func h3AppendSeqMeta(to headers: inout [(name: String, value: String)], seq: Int64) {
        switch configuration.seqPlacement {
        case .header:
            headers.append((name: configuration.normalizedSeqKey.lowercased(), value: "\(seq)"))
        case .cookie:
            headers.append((name: "cookie", value: "\(configuration.normalizedSeqKey)=\(seq)"))
        default:
            break
        }
    }
}
