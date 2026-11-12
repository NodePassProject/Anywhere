//
//  TsudokuHTTPHT.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import CryptoKit
import Foundation
import Synchronization

// MARK: - Route

nonisolated final class TsudokuRoute: Sendable {
    let configuration: ProxyConfiguration
    let directDialHost: String
    let isDirect: Bool
    private let parentChain: [ProxyConfiguration]
    private let tunnel: Mutex<ProxyConnection?>

    init(_ configuration: ProxyConfiguration, directDialHost: String, tunnel: ProxyConnection? = nil, parentChain: [ProxyConfiguration] = []) {
        self.configuration = configuration
        self.directDialHost = directDialHost
        self.parentChain = parentChain
        self.tunnel = Mutex(tunnel)
        isDirect = tunnel == nil && parentChain.isEmpty && (configuration.chain ?? []).isEmpty
    }

    var authority: String {
        let host = configuration.serverAddress
        return (host.contains(":") ? "[\(host)]" : host) + ":\(configuration.serverPort)"
    }

    func connect() async throws -> ProxyConnection {
        let factory = SudokuConnectionFactory(
            configuration: configuration, initialTunnel: tunnel.withLock { t in defer { t = nil }; return t },
            directDialHost: directDialHost, parentChain: parentChain
        )
        do {
            return TsudokuRouted(try await factory.openConnection(), factory)
        } catch {
            factory.closeAll()
            throw error
        }
    }

    func close() {
        tunnel.withLock { t in defer { t = nil }; return t }?.cancel()
    }
}

private nonisolated final class TsudokuRouted: ProxyConnection {
    private let inner: ProxyConnection
    private let factory: SudokuConnectionFactory

    init(_ inner: ProxyConnection, _ factory: SudokuConnectionFactory) {
        self.inner = inner
        self.factory = factory
    }

    var isConnected: Bool { inner.isConnected }
    func sendRaw(_ data: Data) async throws { try await inner.sendRaw(data) }
    func receiveRaw() async throws -> Data? { try await inner.receiveRaw() }
    func cancel() { factory.closeAll() }
}

// MARK: - Dialer

nonisolated protocol TsudokuHTTP: Sendable {
    func post(_ path: String, _ body: Data) async throws -> any TsudokuHTTPResponse
    func close()
}

nonisolated protocol TsudokuHTTPResponse: AnyObject, Sendable {
    func read() async throws -> Data?
    func close()
}

nonisolated final class TsudokuHTTPHT: Sendable {
    static let kindPush: UInt8 = 0
    static let kindPull: UInt8 = 1
    static let pushers = 4
    static let window: UInt32 = 16
    static let maxPush = 256 << 10
    static let maxBuffer = 1 << 20
    static let status = AnywhereError.proxy(.sudoku, .protocolViolation(detail: "httpht: unexpected response"))

    private let key: Data
    private let prefix: String
    private let http: any TsudokuHTTP
    private let route: TsudokuRoute

    init(_ sudoku: SudokuConfiguration, route: TsudokuRoute) throws {
        self.route = route
        key = Data(SHA256.hash(data: Data(("tsudoku httpht" + sudoku.serverKey).utf8)))
        let url = sudoku.httphtHost.isEmpty ? "http://" + route.authority : sudoku.httphtHost
        let secure = url.lowercased().hasPrefix("https://")
        guard secure || url.lowercased().hasPrefix("http://") else {
            throw AnywhereError.proxy(.sudoku, .invalidConfiguration(detail: "httpht: not an http(s) URL"))
        }
        let rest = url.dropFirst(secure ? 8 : 7)
        let slash = rest.firstIndex { "/?#".contains($0) } ?? rest.endIndex
        let authority = String(rest[..<slash])
        var path = rest[slash...].prefix { $0 != "?" && $0 != "#" }
        while path.last == "/" { path.removeLast() }
        prefix = path + "/"
        guard !authority.isEmpty else {
            throw AnywhereError.proxy(.sudoku, .invalidConfiguration(detail: "httpht: no host"))
        }
        let serverName = authority.hasPrefix("[")
            ? String(authority.dropFirst().prefix { $0 != "]" })
            : String(authority.prefix { $0 != ":" })
        if !secure {
            http = TsudokuH1(route, authority: authority)
        } else if sudoku.udp == .force && route.isDirect {
            http = TsudokuH3(route, authority: authority, serverName: serverName)
        } else {
            http = TsudokuH2(route, authority: authority, serverName: serverName)
        }
    }

    func dial() -> ProxyConnection { TsudokuHTTPHTConnection(self) }

    func close() {
        http.close()
        route.close()
    }

    func post(_ kind: UInt8, _ sid: Data, _ seq: UInt32, _ body: Data) async throws -> any TsudokuHTTPResponse {
        try await http.post(path(kind, sid, seq), body)
    }

    private func path(_ kind: UInt8, _ sid: Data, _ seq: UInt32) -> String {
        var b = tsudokuRandom(12)
        let stream = tsudokuSHAKE256(key + b, count: 21)
        var field = sid
        field.append(kind)
        field.append(contentsOf: [UInt8(seq >> 24), UInt8(truncatingIfNeeded: seq >> 16), UInt8(truncatingIfNeeded: seq >> 8), UInt8(truncatingIfNeeded: seq)])
        b.append(contentsOf: zip(field, stream).map { $0 ^ $1 })
        b.append(contentsOf: HMAC<SHA256>.authenticationCode(for: b, using: SymmetricKey(data: key)).prefix(8))
        b.append(tsudokuRandom(Int(UInt8.random(in: 0...255) & 15)))
        return prefix + b.base64URLEncodedString()
    }
}

nonisolated func tsudokuRandom(_ n: Int) -> Data {
    Data((0..<n).map { _ in UInt8.random(in: 0...255) })
}

// MARK: - Connection

nonisolated final class TsudokuHTTPHTConnection: ProxyConnection {
    private struct State {
        var wbuf = Data()
        var seq: UInt32 = 0
        var low: UInt32 = 0
        var acks = Set<UInt32>()
        var pushes: [UInt32: Task<Void, Never>] = [:]
        var pull: (any TsudokuHTTPResponse)?
        var pulls: UInt32 = 0
        var pulling: Task<any TsudokuHTTPResponse, Error>?
        var error: Error?
    }
    private let ht: TsudokuHTTPHT
    private let sid = tsudokuRandom(16)
    private let state = Mutex(State())
    private let writable = TsudokuSignal()

    init(_ ht: TsudokuHTTPHT) { self.ht = ht }

    var isConnected: Bool { state.withLock { $0.error == nil } }

    func sendRaw(_ data: Data) async throws {
        while try state.withLock({ s -> Bool in
            if let e = s.error { throw e }
            guard s.wbuf.count < TsudokuHTTPHT.maxBuffer else { return true }
            if s.wbuf.isEmpty { s.wbuf = data } else { s.wbuf.append(data) }
            return false
        }) {
            await writable.wait()
        }
        push()
    }

    func receiveRaw() async throws -> Data? {
        while true {
            let current = state.withLock { $0.pull }
            let pull = if let current { current } else { try await nextPull() }
            do {
                if let d = try await pull.read() {
                    if d.isEmpty { continue }
                    return d
                }
            } catch {
                fail(error)
                throw error
            }
            state.withLock { s in if s.pull === pull { s.pull = nil } }
            pull.close()
        }
    }

    func cancel() { fail(TsudokuError.closed) }

    private func nextPull() async throws -> any TsudokuHTTPResponse {
        let task = try state.withLock { s in
            if let e = s.error { throw e }
            let seq = s.pulls
            s.pulls &+= 1
            let task = Task { [ht, sid] in try await ht.post(TsudokuHTTPHT.kindPull, sid, seq, Data()) }
            s.pulling = task
            return task
        }
        do {
            let pull = try await task.value
            let kept = state.withLock { s -> Bool in
                s.pulling = nil
                guard s.error == nil else { return false }
                s.pull = pull
                return true
            }
            guard kept else {
                pull.close()
                throw TsudokuError.closed
            }
            return pull
        } catch {
            fail(error)
            throw error
        }
    }

    private func push() {
        state.withLock { s in
            while s.error == nil, !s.wbuf.isEmpty, s.pushes.count < TsudokuHTTPHT.pushers, s.seq &- s.low < TsudokuHTTPHT.window {
                let body: Data
                if s.wbuf.count <= TsudokuHTTPHT.maxPush {
                    body = s.wbuf
                    s.wbuf = Data()
                } else {
                    let end = s.wbuf.startIndex + TsudokuHTTPHT.maxPush
                    body = s.wbuf.subdata(in: s.wbuf.startIndex..<end)
                    s.wbuf.removeSubrange(..<end)
                }
                let seq = s.seq
                s.seq &+= 1
                s.pushes[seq] = Task { await self.run(seq, body) }
            }
        }
        writable.notify()
    }

    private func run(_ seq: UInt32, _ body: Data) async {
        do {
            try await ht.post(TsudokuHTTPHT.kindPush, sid, seq, body).close()
        } catch {
            return fail(error)
        }
        state.withLock { s in
            s.pushes[seq] = nil
            s.acks.insert(seq)
            while s.acks.remove(s.low) != nil { s.low &+= 1 }
        }
        push()
    }

    private func fail(_ error: Error) {
        guard let (pull, pulling, pushes) = state.withLock({ s -> ((any TsudokuHTTPResponse)?, Task<any TsudokuHTTPResponse, Error>?, [Task<Void, Never>])? in
            guard s.error == nil else { return nil }
            s.error = error
            defer {
                s.pull = nil
                s.pulling = nil
                s.pushes = [:]
                s.wbuf = Data()
            }
            return (s.pull, s.pulling, Array(s.pushes.values))
        }) else { return }
        pull?.close()
        pulling?.cancel()
        for p in pushes { p.cancel() }
        writable.notify()
    }
}

// MARK: - HTTP/1.1

nonisolated final class TsudokuH1: TsudokuHTTP {
    private struct State {
        var idle: [TsudokuH1Conn] = []
        var closed = false
    }
    private let route: TsudokuRoute
    private let head: String
    private let state = Mutex(State())

    init(_ route: TsudokuRoute, authority: String) {
        self.route = route
        head = "Host: \(authority)\r\nUser-Agent: \(ProxyUserAgent.default)\r\nContent-Type: application/octet-stream\r\n"
    }

    func post(_ path: String, _ body: Data) async throws -> any TsudokuHTTPResponse {
        var request = Data("POST \(path) HTTP/1.1\r\n\(head)Content-Length: \(body.count)\r\n\r\n".utf8)
        request.append(body)
        while let c = try reuse() {
            do { return try await c.exchange(request, self) } catch where c.silent && !Task.isCancelled {}
        }
        return try await TsudokuH1Conn(try await route.connect()).exchange(request, self)
    }

    func close() {
        let idle = state.withLock { s in
            s.closed = true
            defer { s.idle = [] }
            return s.idle
        }
        for c in idle { c.conn.cancel() }
    }

    private func reuse() throws -> TsudokuH1Conn? {
        let now = ContinuousClock.now
        let (c, stale) = try state.withLock { s in
            if s.closed { throw TsudokuError.closed }
            let fresh = s.idle.firstIndex { now - $0.idleSince < .seconds(30) } ?? s.idle.endIndex
            let stale = Array(s.idle[..<fresh])
            s.idle.removeFirst(fresh)
            return (s.idle.popLast(), stale)
        }
        for c in stale { c.conn.cancel() }
        return c
    }

    fileprivate func release(_ c: TsudokuH1Conn) {
        c.idleSince = .now
        let drop = state.withLock { s -> TsudokuH1Conn? in
            if s.closed { return c }
            s.idle.append(c)
            return s.idle.count > 2 * TsudokuHTTPHT.pushers + 2 ? s.idle.removeFirst() : nil
        }
        drop?.conn.cancel()
    }
}

private nonisolated final class TsudokuH1Conn: @unchecked Sendable {
    let conn: ProxyConnection
    var silent = true
    var idleSince = ContinuousClock.now
    private var buf = Data()
    private var pos = 0

    init(_ conn: ProxyConnection) {
        self.conn = conn
        pos = buf.startIndex
    }

    func exchange(_ request: Data, _ owner: TsudokuH1) async throws -> TsudokuH1Response {
        do {
            return try await withTaskCancellationHandler {
                silent = true
                try await conn.sendRaw(request)
                let status = try await line()
                guard status.hasPrefix("HTTP/1."), status.split(separator: " ", maxSplits: 2).dropFirst().first == "200" else {
                    throw TsudokuHTTPHT.status
                }
                var keep = status.hasPrefix("HTTP/1.1")
                var length: Int?
                var chunked = false
                while true {
                    let h = try await line()
                    if h.isEmpty { break }
                    guard let colon = h.firstIndex(of: ":") else { continue }
                    let name = h[..<colon].lowercased()
                    let value = h[h.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
                    switch name {
                    case "content-length":
                        guard let n = Int(value), n >= 0 else { throw TsudokuHTTPHT.status }
                        length = n
                    case "transfer-encoding": chunked = value.hasSuffix("chunked")
                    case "connection": keep = keep && value != "close"
                    default: break
                    }
                }
                let body: TsudokuH1Response.Body = chunked ? .chunk(0) : length.map { .length($0) } ?? .eof
                if case .eof = body { keep = false }
                return TsudokuH1Response(self, owner, body, keep: keep)
            } onCancel: {
                conn.cancel()
            }
        } catch {
            conn.cancel()
            throw error
        }
    }

    private func fill() async throws {
        guard let d = try await conn.receiveRaw(), !d.isEmpty else { throw TsudokuError.closed }
        silent = false
        if pos == buf.endIndex {
            buf = d
        } else {
            var b = Data(buf[pos...])
            b.append(d)
            buf = b
        }
        pos = buf.startIndex
    }

    func line() async throws -> String {
        var scanned = 0
        while true {
            if let lf = buf[(pos + scanned)...].firstIndex(of: 0x0A) {
                let end = lf > pos && buf[lf - 1] == 0x0D ? lf - 1 : lf
                defer { pos = lf + 1 }
                return String(decoding: buf[pos..<end], as: UTF8.self)
            }
            scanned = buf.endIndex - pos
            guard scanned < 16 << 10 else { throw TsudokuError.violation("httpht: header line too long") }
            try await fill()
        }
    }

    func take(_ max: Int) async throws -> Data {
        if pos == buf.endIndex { try await fill() }
        let n = min(max, buf.endIndex - pos)
        defer { pos += n }
        return pos == buf.startIndex && n == buf.count ? buf : buf[pos..<(pos + n)]
    }
}

private nonisolated final class TsudokuH1Response: TsudokuHTTPResponse, @unchecked Sendable {
    enum Body {
        case length(Int)
        case chunk(Int)
        case chunkEnd
        case eof
        case done
    }
    private let c: TsudokuH1Conn
    private let owner: TsudokuH1
    private let keep: Bool
    private var body: Body
    private let settled = Atomic<Bool>(false)

    init(_ c: TsudokuH1Conn, _ owner: TsudokuH1, _ body: Body, keep: Bool) {
        self.c = c
        self.owner = owner
        self.body = body
        self.keep = keep
        if case .length(0) = body { finish() }
    }

    func read() async throws -> Data? {
        while true {
            switch body {
            case .done, .length(0):
                finish()
                return nil
            case .length(let n):
                let d = try await c.take(n)
                body = .length(n - d.count)
                return d
            case .chunk(0):
                let size = try await c.line()
                guard let n = Int(size.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces), radix: 16), n >= 0 else {
                    throw TsudokuError.violation("httpht: bad chunk")
                }
                if n == 0 {
                    while try await !c.line().isEmpty {}
                    body = .done
                } else {
                    body = .chunk(n)
                }
            case .chunk(let n):
                let d = try await c.take(n)
                body = d.count == n ? .chunkEnd : .chunk(n - d.count)
                return d
            case .chunkEnd:
                guard try await c.line().isEmpty else { throw TsudokuError.violation("httpht: bad chunk") }
                body = .chunk(0)
            case .eof:
                do { return try await c.take(.max) } catch AnywhereError.proxy(.sudoku, .connectionClosed) {
                    body = .done
                }
            }
        }
    }

    private func finish() {
        body = .done
        guard !settled.exchange(true, ordering: .relaxed) else { return }
        if keep { owner.release(c) } else { c.conn.cancel() }
    }

    func close() {
        guard !settled.exchange(true, ordering: .relaxed) else { return }
        c.conn.cancel()
    }
}

// MARK: - HTTP/2

nonisolated final class TsudokuH2: TsudokuHTTP {
    private let route: TsudokuRoute
    private let authority: String
    private let serverName: String
    private let slot = TsudokuSlot<TsudokuH2Conn>()

    init(_ route: TsudokuRoute, authority: String, serverName: String) {
        self.route = route
        self.authority = authority
        self.serverName = serverName
    }

    func post(_ path: String, _ body: Data) async throws -> any TsudokuHTTPResponse {
        let block = HPACKEncoder.encodeHeaderBlock([
            (":method", "POST"), (":scheme", "https"), (":authority", authority), (":path", path),
            ("content-type", "application/octet-stream"), ("content-length", String(body.count)),
            ("user-agent", ProxyUserAgent.default),
        ])
        let dial: @Sendable () async throws -> TsudokuH2Conn = { [route, serverName] in
            try await TsudokuH2Conn.dial(route, serverName: serverName)
        }
        for attempt in 1...3 {
            let conn = try await slot.get(replacing: nil, dial)
            guard let id = conn.open(block, endStream: body.isEmpty) else { continue }
            let stream = TsudokuH2Response(conn, id)
            do {
                try await withTaskCancellationHandler {
                    if !body.isEmpty { try await conn.send(id, body) }
                    guard try await conn.status(id) == 200 else { throw TsudokuHTTPHT.status }
                } onCancel: {
                    stream.close()
                }
                return stream
            } catch is TsudokuH2Refused where attempt < 3 {
                stream.close()
            } catch {
                stream.close()
                throw error
            }
        }
        throw TsudokuError.closed
    }

    func close() { slot.close() }
}

private nonisolated final class TsudokuH2Response: TsudokuHTTPResponse {
    private let conn: TsudokuH2Conn
    private let id: UInt32

    init(_ conn: TsudokuH2Conn, _ id: UInt32) {
        self.conn = conn
        self.id = id
    }

    func read() async throws -> Data? { try await conn.read(id) }
    func close() { conn.close(id) }
}

nonisolated final class TsudokuH2Conn: TsudokuDialed {
    private struct Stream {
        var window: Int
        var sent: Bool
        var ended = false
        var status: Int?
        var headed: CheckedContinuation<Int, Error>?
        var inbox: [Data] = []
        var queued = 0
        var reader: CheckedContinuation<Data?, Error>?
        var error: Error?
        var unacked = 0
    }
    private struct State {
        var streams: [UInt32: Stream] = [:]
        var next: UInt32 = 1
        var away = false
        var error: Error?
        var window = 65_535
        var initial = 65_535
        var frame = 16_384
        var unacked = 0
        var out: [Data] = []
        var blocked: [CheckedContinuation<Void, Never>] = []
    }
    private static let streamWindow = 4 << 20
    private static let connWindow = 16 << 20

    private let state = Mutex(State())
    private let wake = TsudokuSignal()
    private let tls: TLSRecordConnection
    private let client: TLSClient

    static func dial(_ route: TsudokuRoute, serverName: String) async throws -> TsudokuH2Conn {
        let base = try await route.connect()
        let client = TLSClient(configuration: TLSConfiguration(serverName: serverName, alpn: ["h2"]))
        do {
            let tls = try await client.connect(overTunnel: base)
            guard tls.negotiatedALPN == "h2" else {
                tls.cancel()
                throw TsudokuError.violation("httpht: the server does not speak HTTP/2")
            }
            return TsudokuH2Conn(tls, client)
        } catch {
            client.cancel()
            base.cancel()
            throw error
        }
    }

    private init(_ tls: TLSRecordConnection, _ client: TLSClient) {
        self.tls = tls
        self.client = client
        var hello = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        hello.append(HTTP2Framer.settingsFrame([(id: 2, value: 0), (id: 4, value: UInt32(Self.streamWindow))]).serialized)
        hello.append(HTTP2Framer.windowUpdateFrame(streamID: 0, increment: UInt32(Self.connWindow - 65_535)).serialized)
        state.withLock { $0.out = [hello] }
        Task { await self.writeLoop() }
        Task { await self.readLoop() }
    }

    var isDone: Bool { state.withLock { $0.away || $0.error != nil } }

    func close() { fail(TsudokuError.closed) }

    func open(_ block: Data, endStream: Bool) -> UInt32? {
        let id = state.withLock { s -> UInt32? in
            guard !s.away, s.error == nil else { return nil }
            let id = s.next
            s.next += 2
            if s.next >= 1 << 31 - 2 { s.away = true }
            s.streams[id] = Stream(window: s.initial, sent: endStream)
            s.out.append(HTTP2Framer.headersFrame(streamID: id, headerBlock: block, endStream: endStream).serialized)
            return id
        }
        if id != nil { wake.notify() }
        return id
    }

    func send(_ id: UInt32, _ body: Data) async throws {
        var at = body.startIndex
        while true {
            try state.withLock { s in
                if let e = s.error { throw e }
                guard let st = s.streams[id] else { throw TsudokuError.closed }
                if let e = st.error { throw e }
                while at < body.endIndex {
                    let n = min(body.endIndex - at, s.window, s.streams[id]!.window, s.frame)
                    guard n > 0 else { break }
                    let end = at + n == body.endIndex
                    s.window -= n
                    s.streams[id]!.window -= n
                    s.streams[id]!.sent = end
                    s.out.append(HTTP2Framer.dataFrame(streamID: id, payload: body[at..<(at + n)], endStream: end).serialized)
                    at += n
                }
            }
            wake.notify()
            if at == body.endIndex { return }
            await withCheckedContinuation { c in
                let now = state.withLock { s -> Bool in
                    guard s.error == nil, let st = s.streams[id], st.error == nil, s.window <= 0 || st.window <= 0 else { return true }
                    s.blocked.append(c)
                    return false
                }
                if now { c.resume() }
            }
        }
    }

    func status(_ id: UInt32) async throws -> Int {
        try await withCheckedThrowingContinuation { c in
            let r = state.withLock { s -> Result<Int, Error>? in
                guard let st = s.streams[id] else { return .failure(s.error ?? TsudokuError.closed) }
                if let e = st.error { return .failure(e) }
                if let v = st.status { return .success(v) }
                s.streams[id]!.headed = c
                return nil
            }
            if let r { c.resume(with: r) }
        }
    }

    func read(_ id: UInt32) async throws -> Data? {
        let d: Data? = try await withCheckedThrowingContinuation { c in
            let r = state.withLock { s -> Result<Data?, Error>? in
                guard s.streams[id] != nil else { return .failure(s.error ?? TsudokuError.closed) }
                if !s.streams[id]!.inbox.isEmpty {
                    let d = s.streams[id]!.inbox.removeFirst()
                    s.streams[id]!.queued -= d.count
                    return .success(d)
                }
                if let e = s.streams[id]!.error { return .failure(e) }
                if s.streams[id]!.ended { return .success(nil) }
                s.streams[id]!.reader = c
                return nil
            }
            if let r { c.resume(with: r) }
        }
        if let d { credit(id, d.count) }
        return d
    }

    func close(_ id: UInt32) {
        let (st, blocked, drained) = state.withLock { s -> (Stream?, [CheckedContinuation<Void, Never>], Bool) in
            guard let st = s.streams.removeValue(forKey: id) else { return (nil, [], false) }
            if !(st.sent && st.ended) && s.error == nil {
                s.out.append(HTTP2Framer.rstStreamFrame(streamID: id, errorCode: 0x8).serialized)
            }
            _ = Self.creditConnection(&s, st.inbox.reduce(0) { $0 + $1.count })
            defer { s.blocked = [] }
            return (st, s.blocked, s.away && s.streams.isEmpty)
        }
        guard let st else { return }
        st.headed?.resume(throwing: TsudokuError.closed)
        st.reader?.resume(throwing: TsudokuError.closed)
        for c in blocked { c.resume() }
        wake.notify()
        if drained { fail(TsudokuError.closed) }
    }

    private func credit(_ id: UInt32, _ n: Int) {
        let queued = state.withLock { s -> Bool in
            let conn = Self.creditConnection(&s, n)
            return Self.creditStream(&s, id, n) || conn
        }
        if queued { wake.notify() }
    }

    private static func creditStream(_ s: inout State, _ id: UInt32, _ n: Int) -> Bool {
        guard s.streams[id]?.ended == false else { return false }
        s.streams[id]!.unacked += n
        let unacked = s.streams[id]!.unacked
        guard unacked >= streamWindow / 4 else { return false }
        s.out.append(HTTP2Framer.windowUpdateFrame(streamID: id, increment: UInt32(unacked)).serialized)
        s.streams[id]!.unacked = 0
        return true
    }

    private static func creditConnection(_ s: inout State, _ n: Int) -> Bool {
        s.unacked += n
        guard s.unacked >= connWindow / 4 else { return false }
        s.out.append(HTTP2Framer.windowUpdateFrame(streamID: 0, increment: UInt32(s.unacked)).serialized)
        s.unacked = 0
        return true
    }

    private func fail(_ error: Error) {
        guard let (streams, blocked) = state.withLock({ s -> ([Stream], [CheckedContinuation<Void, Never>])? in
            guard s.error == nil else { return nil }
            s.error = error
            defer {
                s.streams = [:]
                s.blocked = []
                s.out = []
            }
            return (Array(s.streams.values), s.blocked)
        }) else { return }
        for st in streams {
            st.headed?.resume(throwing: error)
            st.reader?.resume(throwing: error)
        }
        for c in blocked { c.resume() }
        wake.notify()
        tls.cancel()
        client.cancel()
    }

    private func writeLoop() async {
        while let batch = state.withLock({ s -> [Data]? in
            guard s.error == nil else { return nil }
            defer { s.out = [] }
            return s.out
        }) {
            if batch.isEmpty {
                await wake.wait()
                continue
            }
            do { try await tls.send(contentsOf: batch) } catch { return fail(error) }
        }
    }

    // MARK: Reading

    private func readLoop() async {
        let decoder = HPACKDecoder()
        var block = Data()
        var blockID: UInt32 = 0
        var blockEnds = false
        var buf = Data()
        do {
            while true {
                guard let d = try await tls.receive(), !d.isEmpty else { throw TsudokuError.closed }
                if buf.isEmpty { buf = d } else { buf.append(d) }
                var i = buf.startIndex
                while buf.endIndex - i >= 9 {
                    let n = Int(buf[i]) << 16 | Int(buf[i + 1]) << 8 | Int(buf[i + 2])
                    guard n <= 16_384 else { throw TsudokuError.violation("httpht: oversized frame") }
                    guard buf.endIndex - i >= 9 + n else { break }
                    let type = buf[i + 3], flags = buf[i + 4]
                    let id = (UInt32(buf[i + 5]) << 24 | UInt32(buf[i + 6]) << 16 | UInt32(buf[i + 7]) << 8 | UInt32(buf[i + 8])) & 0x7FFF_FFFF
                    var p = buf[(i + 9)..<(i + 9 + n)]
                    i += 9 + n
                    guard blockID == 0 ? type != 9 : type == 9 && id == blockID else {
                        throw TsudokuError.violation("httpht: broken header block")
                    }
                    switch type {
                    case 0:
                        let size = p.count
                        if flags & HTTP2FrameFlags.padded != 0 { p = try Self.unpad(p) }
                        try deliver(id, p, size: size, end: flags & HTTP2FrameFlags.endStream != 0)
                    case 1, 9:
                        if type == 1 {
                            if flags & HTTP2FrameFlags.padded != 0 { p = try Self.unpad(p) }
                            if flags & 0x20 != 0 {
                                guard p.count >= 5 else { throw TsudokuError.violation("httpht: bad frame") }
                                p = p.dropFirst(5)
                            }
                            block = Data(p)
                            blockID = id
                            blockEnds = flags & HTTP2FrameFlags.endStream != 0
                        } else {
                            block.append(p)
                            guard block.count <= 64 << 10 else { throw TsudokuError.violation("httpht: oversized header block") }
                        }
                        guard flags & HTTP2FrameFlags.endHeaders != 0 else { continue }
                        guard let fields = decoder.decodeHeaders(from: block)?.fields else {
                            throw TsudokuError.violation("httpht: bad header block")
                        }
                        headers(blockID, fields.first { $0.name == ":status" }.flatMap { Int($0.value) }, end: blockEnds)
                        block = Data()
                        blockID = 0
                    case 3:
                        guard p.count == 4 else { throw TsudokuError.violation("httpht: bad frame") }
                        let refused = Tsumux.bigEndian(p, p.startIndex, as: UInt32.self) == 0x7
                        reset(id, refused ? TsudokuH2Refused() : TsudokuError.violation("httpht: stream reset"))
                    case 4:
                        guard flags & HTTP2FrameFlags.ack == 0 else { continue }
                        try settings(HTTP2Framer.parseSettings(payload: Data(p)))
                    case 6:
                        guard flags & HTTP2FrameFlags.ack == 0 else { continue }
                        state.withLock { $0.out.append(HTTP2Framer.pingAckFrame(opaqueData: Data(p)).serialized) }
                        wake.notify()
                    case 7:
                        guard let g = HTTP2Framer.parseGoaway(payload: Data(p)) else { throw TsudokuError.violation("httpht: bad frame") }
                        goaway(g.lastStreamID)
                    case 8:
                        guard let inc = HTTP2Framer.parseWindowUpdate(payload: Data(p)) else { throw TsudokuError.violation("httpht: bad frame") }
                        let blocked = state.withLock { s in
                            if id == 0 { s.window += Int(inc) } else { s.streams[id]?.window += Int(inc) }
                            defer { s.blocked = [] }
                            return s.blocked
                        }
                        for c in blocked { c.resume() }
                    default:
                        break
                    }
                }
                buf = i == buf.endIndex ? Data() : Data(buf[i...])
            }
        } catch {
            fail(error)
        }
    }

    private static func unpad(_ p: Data) throws -> Data {
        guard let pad = p.first, Int(pad) < p.count else { throw TsudokuError.violation("httpht: bad padding") }
        return p[(p.startIndex + 1)..<(p.endIndex - Int(pad))]
    }

    private func deliver(_ id: UInt32, _ data: Data, size: Int, end: Bool) throws {
        let (reader, queued) = try state.withLock { s -> (CheckedContinuation<Data?, Error>?, Bool) in
            guard s.streams[id] != nil else { return (nil, Self.creditConnection(&s, size)) }
            let pad = size - data.count
            let conn = Self.creditConnection(&s, pad)
            let queued = Self.creditStream(&s, id, pad) || conn
            if end { s.streams[id]!.ended = true }
            if let r = s.streams[id]!.reader, !data.isEmpty || end {
                s.streams[id]!.reader = nil
                return (r, queued)
            }
            if !data.isEmpty {
                s.streams[id]!.queued += data.count
                guard s.streams[id]!.queued <= Self.streamWindow else { throw TsudokuError.violation("httpht: flow control") }
                s.streams[id]!.inbox.append(data)
            }
            return (nil, queued)
        }
        reader?.resume(returning: data.isEmpty ? nil : data)
        if queued { wake.notify() }
    }

    private func headers(_ id: UInt32, _ status: Int?, end: Bool) {
        typealias Headed = CheckedContinuation<Int, Error>
        let (headed, answer, reader) = state.withLock { s -> (Headed?, Result<Int, Error>, CheckedContinuation<Data?, Error>?) in
            guard s.streams[id] != nil else { return (nil, .failure(TsudokuHTTPHT.status), nil) }
            if s.streams[id]!.status == nil, let status, status >= 200 {
                s.streams[id]!.status = status
                defer { s.streams[id]!.headed = nil }
                return (s.streams[id]!.headed, .success(status), end ? Self.end(&s, id) : nil)
            }
            guard end else { return (nil, .failure(TsudokuHTTPHT.status), nil) }
            let reader = Self.end(&s, id)
            guard s.streams[id]!.status == nil else { return (nil, .failure(TsudokuHTTPHT.status), reader) }
            s.streams[id]!.error = TsudokuHTTPHT.status
            defer { s.streams[id]!.headed = nil }
            return (s.streams[id]!.headed, .failure(TsudokuHTTPHT.status), reader)
        }
        headed?.resume(with: answer)
        reader?.resume(returning: nil)
    }

    private static func end(_ s: inout State, _ id: UInt32) -> CheckedContinuation<Data?, Error>? {
        s.streams[id]!.ended = true
        defer { s.streams[id]!.reader = nil }
        return s.streams[id]!.reader
    }

    private func reset(_ id: UInt32, _ error: Error) {
        let (st, blocked) = state.withLock { s -> (Stream?, [CheckedContinuation<Void, Never>]) in
            guard let st = s.streams[id] else { return (nil, []) }
            s.streams[id]!.error = error
            s.streams[id]!.sent = true
            s.streams[id]!.ended = true
            s.streams[id]!.headed = nil
            s.streams[id]!.reader = nil
            defer { s.blocked = [] }
            return (st, s.blocked)
        }
        st?.headed?.resume(throwing: error)
        st?.reader?.resume(throwing: error)
        for c in blocked { c.resume() }
    }

    private func settings(_ list: [(id: UInt16, value: UInt32)]) throws {
        let blocked = try state.withLock { s in
            for (id, value) in list {
                switch id {
                case 4:
                    let delta = Int(value) - s.initial
                    s.initial = Int(value)
                    for k in s.streams.keys { s.streams[k]!.window += delta }
                case 5:
                    guard (16_384...16_777_215).contains(value) else { throw TsudokuError.violation("httpht: bad settings") }
                    s.frame = Int(value)
                default:
                    break
                }
            }
            s.out.append(HTTP2Framer.settingsAckFrame().serialized)
            defer { s.blocked = [] }
            return s.blocked
        }
        for c in blocked { c.resume() }
        wake.notify()
    }

    private func goaway(_ last: UInt32) {
        let (refused, drained) = state.withLock { s in
            s.away = true
            return (s.streams.keys.filter { $0 > last }, s.streams.isEmpty)
        }
        for id in refused { reset(id, TsudokuH2Refused()) }
        if drained { fail(TsudokuError.closed) }
    }
}

private nonisolated struct TsudokuH2Refused: Error {}

// MARK: - HTTP/3

nonisolated final class TsudokuH3: TsudokuHTTP {
    private let route: TsudokuRoute
    private let authority: String
    private let serverName: String
    private let slot = TsudokuSlot<HTTP3Multiplexer>()

    init(_ route: TsudokuRoute, authority: String, serverName: String) {
        self.route = route
        self.authority = authority
        self.serverName = serverName
    }

    func post(_ path: String, _ body: Data) async throws -> any TsudokuHTTPResponse {
        let block = QPACKEncoder.encodePostHeaders(authority: authority, path: path, extraHeaders: [
            ("content-type", "application/octet-stream"), ("content-length", String(body.count)),
            ("user-agent", ProxyUserAgent.default),
        ])
        let dial: @Sendable () async throws -> HTTP3Multiplexer = { [route, serverName] in
            HTTP3Multiplexer(host: route.directDialHost, port: route.configuration.serverPort, serverName: serverName)
        }
        var mux = try await slot.get(replacing: nil, dial)
        var stream = XHTTPH3RequestStream(multiplexer: mux)
        do {
            try await stream.sendRequest(headerBlock: block, endStream: body.isEmpty)
        } catch where mux.isDone && !Task.isCancelled {
            stream.close()
            mux = try await slot.get(replacing: mux, dial)
            stream = XHTTPH3RequestStream(multiplexer: mux)
            try await stream.sendRequest(headerBlock: block, endStream: body.isEmpty)
        }
        let response = TsudokuH3Response(stream, mux)
        do {
            try await withTaskCancellationHandler { [stream] in
                if !body.isEmpty { try await stream.sendBody(body, fin: true) }
                guard try await stream.awaitResponseStatus() == 200 else { throw TsudokuHTTPHT.status }
            } onCancel: {
                response.close()
            }
        } catch {
            response.close()
            throw error
        }
        return response
    }

    func close() { slot.close() }
}

private nonisolated final class TsudokuH3Response: TsudokuHTTPResponse {
    private let stream: XHTTPH3RequestStream
    private let mux: HTTP3Multiplexer

    init(_ stream: XHTTPH3RequestStream, _ mux: HTTP3Multiplexer) {
        self.stream = stream
        self.mux = mux
    }

    func read() async throws -> Data? { try await stream.receive() }
    func close() { stream.close() }
}

nonisolated extension HTTP3Multiplexer: TsudokuDialed {
    var isDone: Bool { isRetired || poolIsStreamBlocked }
    func close() { close(error: nil) }
}
