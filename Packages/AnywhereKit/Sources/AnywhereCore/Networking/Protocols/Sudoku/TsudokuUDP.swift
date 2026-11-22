//
//  TsudokuUDP.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import Foundation
import CryptoKit
import Synchronization

nonisolated extension QUICTuning {
    static let tsudoku = QUICTuning(
        cc: .bbr,
        maxStreamWindow: 16 << 20,
        maxWindow: 32 << 20,
        initialMaxData: 8 << 20,
        initialMaxStreamDataBidiLocal: 4 << 20,
        initialMaxStreamDataBidiRemote: 0,
        initialMaxStreamDataUni: 0,
        initialMaxStreamsBidi: 0,
        initialMaxStreamsUni: 0,
        maxIdleTimeout: 30 * 1_000_000_000,
        handshakeTimeout: 10 * 1_000_000_000,
        keepAliveTimeout: 0,
        ackThreshold: 10,
        disableActiveMigration: true
    )
}

// MARK: - Packet session

nonisolated final class TsudokuPacketLink: QUICPacketObfuscator {
    private static let maxPacket = 1400
    fileprivate static let maxFragments = 15
    fileprivate static let maxPending = 32

    private let hello: Data
    private let c2s: Data
    private let room: Int
    private let ready = Atomic<Bool>(false)

    fileprivate struct Sender: @unchecked Sendable {
        let encoder: TsudokuDatagrams.Encoder
        var id: UInt16 = 0
        var plain: [UInt8] = []
    }
    private let sender: Mutex<Sender>

    fileprivate struct Partial {
        var parts = [Data](repeating: Data(), count: TsudokuPacketLink.maxFragments)
        var have: UInt16 = 0
        let count: Int
    }
    fileprivate struct Receiver {
        let finisher: TsudokuFinisher
        var decoder: TsudokuDatagrams?
        var export: Data?
        var pending: [UInt16: Partial] = [:]
    }
    private let receiver: Mutex<Receiver>

    init(client: TsudokuClient) throws {
        let rate = client.rate
        let h = try client.hello(maxPad: min(255, Int(Double(Self.maxPacket) / (4 * (1 + rate))) - 70))
        hello = h.message
        c2s = h.c2s
        room = Int(Double(Self.maxPacket / 5 * 4 - 7) / (1 + rate))
        let tables = TsudokuDatagrams(keys: TsudokuKeys(up: h.c2s, down: Data()), direction: .up)
        sender = Mutex(Sender(encoder: TsudokuDatagrams.Encoder(tables, rate: rate)))
        receiver = Mutex(Receiver(finisher: h.finisher))
    }

    func seal(_ packet: UnsafeRawBufferPointer) -> [Data] {
        var out = ready.load(ordering: .acquiring) ? [Data]() : [hello]
        sender.withLock { s in
            if 1 + packet.count <= room {
                out.append(s.encode(0, nil, packet))
                return
            }
            let n = (packet.count + room - 4) / (room - 3)
            guard n <= Self.maxFragments else { return }
            let piece = (packet.count + n - 1) / n
            s.id &+= 1
            for i in 0..<n {
                let part = UnsafeRawBufferPointer(rebasing: packet[(i * piece)..<min((i + 1) * piece, packet.count)])
                out.append(s.encode(UInt8(n << 4 | i), s.id, part))
            }
        }
        return out
    }

    func open(_ datagram: Data) -> Data? {
        receiver.withLock { r -> Data? in
            guard let decoder = r.decoder else {
                var f = r.finisher
                if let keys = try? f.feed(datagram) {
                    r.decoder = TsudokuDatagrams(keys: TsudokuKeys(up: c2s, down: keys.s2c), direction: .down)
                    r.export = keys.export
                    ready.store(true, ordering: .releasing)
                }
                return nil
            }
            var b = Data(datagram)
            guard let n = b.withUnsafeMutableBytes({ decoder.decode($0) }), n > 0 else { return nil }
            b.count = n
            return r.message(b)
        }
    }

    var serverKey: Data? {
        receiver.withLock { $0.export }.flatMap { try? Curve25519.Signing.PrivateKey(rawRepresentation: $0).publicKey.rawRepresentation }
    }
}

nonisolated private extension TsudokuPacketLink.Sender {
    mutating func encode(_ head: UInt8, _ id: UInt16?, _ body: UnsafeRawBufferPointer) -> Data {
        plain.removeAll(keepingCapacity: true)
        plain.append(head)
        if let id {
            plain.append(UInt8(id >> 8))
            plain.append(UInt8(truncatingIfNeeded: id))
        }
        plain.append(contentsOf: body)
        var out = Data(count: encoder.capacity(for: plain.count))
        let n = plain.withUnsafeBytes { src in
            out.withUnsafeMutableBytes { encoder.encode(src, into: $0.baseAddress!) }
        }
        out.count = n
        return out
    }
}

nonisolated private extension TsudokuPacketLink.Receiver {
    mutating func message(_ b: Data) -> Data? {
        if b[0] == 0 { return b.count > 1 ? b.subdata(in: 1..<b.count) : nil }
        let count = Int(b[0] >> 4), i = Int(b[0] & 15)
        guard count >= 2, i < count, b.count >= 3 else { return nil }
        let id = UInt16(b[1]) << 8 | UInt16(b[2])
        if pending[id]?.count != count {
            pending[id &- UInt16(TsudokuPacketLink.maxPending)] = nil
            if pending.count >= TsudokuPacketLink.maxPending { pending.removeAll() }
            pending[id] = TsudokuPacketLink.Partial(count: count)
        }
        guard pending[id]!.have & (1 << i) == 0 else { return nil }
        pending[id]!.parts[i] = b.subdata(in: 3..<b.count)
        pending[id]!.have |= 1 << i
        guard let m = pending[id], m.have == 1 << count - 1 else { return nil }
        pending[id] = nil
        var msg = Data(capacity: m.parts.reduce(0) { $0 + $1.count })
        for part in m.parts[..<count] { msg.append(part) }
        return msg.isEmpty ? nil : msg
    }
}

// MARK: - QUIC connection

nonisolated final class TsudokuQUIC: Sendable {
    private let host: String
    private let port: UInt16
    private let client: TsudokuClient
    private let slot = TsudokuSlot<TsudokuQUICLink>()

    init(host: String, port: UInt16, client: TsudokuClient) {
        self.host = host
        self.port = port
        self.client = client
    }

    func open(_ head: Data) async throws -> TsudokuQUICStream {
        let link = try await slot.get(replacing: nil) { [host, port, client] in
            try await TsudokuQUICLink.dial(host: host, port: port, client: client)
        }
        return try await link.open(head)
    }

    func close() { slot.close() }
}

nonisolated final class TsudokuQUICLink: TsudokuDialed {
    let quic: QUICConnection

    private struct State {
        var streams: [Int64: TsudokuQUICStream] = [:]
        var creditWaiters: [CheckedContinuation<Void, Never>] = []
        var error: Error?
    }
    private let state = Mutex(State())
    private let keepalive = Mutex<Task<Void, Never>?>(nil)

    private init(_ quic: QUICConnection) {
        self.quic = quic
    }

    static func dial(host: String, port: UInt16, client: TsudokuClient) async throws -> TsudokuQUICLink {
        let packets = try TsudokuPacketLink(client: client)
        let link = TsudokuQUICLink(QUICConnection(
            host: host, port: port, alpn: ["tsudoku"], datagramsEnabled: true, tuning: .tsudoku,
            obfuscator: packets, serverKeyPin: .ed25519 { packets.serverKey }, directMaxUDPPayload: 1452
        ))
        link.quic.handlers.withLock { h in
            h.connectionClosed = { [weak link] error in link?.fail(error) }
            h.streamData = { [weak link] sid, data, fin in link?.stream(sid)?.receive(data, fin: fin) }
            h.streamTermination = { [weak link] sid, error, cause in
                guard let link, let stream = link.stream(sid) else { return }
                if error != nil || cause == .reset { stream.end(error ?? Tsumux.reset_) }
            }
            h.bidiCredit = { [weak link] _ in link?.wake() }
        }
        do {
            try await link.quic.connect()
        } catch {
            link.quic.close(error: error)
            throw error
        }
        link.keepalive.withLock { $0 = Task { [weak link] in await link?.keepaliveLoop() } }
        return link
    }

    var isDone: Bool { state.withLock { $0.error != nil } }

    func close() { quic.close() }

    func open(_ head: Data) async throws -> TsudokuQUICStream {
        while true {
            let stream = try state.withLock { s -> TsudokuQUICStream? in
                if let e = s.error { throw e }
                guard let sid = quic.openBidiStream() else { return nil }
                let stream = TsudokuQUICStream(link: self, id: sid)
                s.streams[sid] = stream
                return stream
            }
            if let stream {
                do { try await stream.write(head) } catch {
                    stream.close()
                    throw error
                }
                return stream
            }
            await withCheckedContinuation { c in
                let now = state.withLock { s in
                    if s.error != nil || quic.availableBidiStreams > 0 { return true }
                    s.creditWaiters.append(c)
                    return false
                }
                if now { c.resume() }
            }
        }
    }

    func remove(_ sid: Int64) { state.withLock { _ = $0.streams.removeValue(forKey: sid) } }

    private func stream(_ sid: Int64) -> TsudokuQUICStream? { state.withLock { $0.streams[sid] } }

    private func wake() {
        let waiters = state.withLock { s in
            defer { s.creditWaiters = [] }
            return s.creditWaiters
        }
        for c in waiters { c.resume() }
    }

    private func fail(_ error: Error) {
        let streams = state.withLock { s -> [TsudokuQUICStream] in
            if s.error == nil { s.error = error }
            defer { s.streams = [:] }
            return Array(s.streams.values)
        }
        keepalive.withLock { $0?.cancel() }
        wake()
        for st in streams { st.end(error) }
    }

    private func keepaliveLoop() async {
        while !Task.isCancelled {
            try? await Task.sleep(nanoseconds: .random(in: 10_000_000_000..<20_000_000_000))
            guard !isDone else { return }
            if state.withLock({ !$0.streams.isEmpty }) { try? await quic.writeDatagrams([Data()]) }
        }
    }
}

nonisolated final class TsudokuQUICStream: Sendable {
    private let link: TsudokuQUICLink
    private let id: Int64

    private struct State {
        var buf = Data()
        var fin = false
        var error: Error?
        var closed = false
    }
    private let state = Mutex(State())
    private let readable = TsudokuSignal()

    fileprivate init(link: TsudokuQUICLink, id: Int64) {
        self.link = link
        self.id = id
    }

    fileprivate func receive(_ data: Data, fin: Bool) {
        state.withLock { s in
            guard !s.closed else { return }
            if s.buf.isEmpty { s.buf = data } else { s.buf.append(data) }
            s.fin = s.fin || fin
        }
        readable.notify()
    }

    fileprivate func end(_ error: Error) {
        state.withLock { s in if s.error == nil { s.error = error } }
        readable.notify()
    }

    func read() async throws -> Data? {
        while true {
            let data = try state.withLock { s -> Data?? in
                if !s.buf.isEmpty {
                    defer { s.buf = Data() }
                    return s.buf
                }
                if let e = s.error { throw e }
                return s.fin ? .some(nil) : nil
            }
            if let data {
                guard let data else { return nil }
                link.quic.extendStreamOffset(id, count: data.count)
                return data.zeroBasedData()
            }
            await readable.wait()
        }
    }

    func write(_ data: Data) async throws {
        try await link.quic.writeStream(id, data: data)
    }

    func close() {
        guard state.withLock({ s in
            defer { s.closed = true; s.buf = Data() }
            return !s.closed
        }) else { return }
        end(TsudokuError.closed)
        link.quic.shutdownStream(id, appErrorCode: 0)
        link.remove(id)
    }
}

// MARK: - Connections

nonisolated final class TsudokuQUICConnection: ProxyConnection {
    private let stream: TsudokuQUICStream
    private let closed = Atomic<Bool>(false)

    init(_ stream: TsudokuQUICStream) { self.stream = stream }

    var isConnected: Bool { !closed.load(ordering: .relaxed) }

    func sendRaw(_ data: Data) async throws { try await stream.write(data) }

    func receiveRaw() async throws -> Data? {
        do { return try await stream.read() } catch AnywhereError.proxy(.sudoku, .connectionClosed) { return nil }
    }

    func cancel() {
        guard !closed.exchange(true, ordering: .relaxed) else { return }
        stream.close()
    }
}

nonisolated final class TsudokuQUICDatagrams: ProxyConnection {
    private static let maxQueue = 64 << 10

    private let stream: TsudokuQUICStream
    private let target: Data
    private let closed = Atomic<Bool>(false)

    private struct Writer {
        var queue = Data()
        var running = false
        var error: Error?
    }
    private let writer = Mutex(Writer())
    private let carry = Mutex(Data())

    init(stream: TsudokuQUICStream, target: Data) {
        self.stream = stream
        self.target = target
    }

    func sending(_ data: Data?) async throws -> Self {
        if let data, !data.isEmpty {
            do { try await sendRaw(data) } catch {
                cancel()
                throw error
            }
        }
        return self
    }

    var deliversDatagrams: Bool { true }

    var isConnected: Bool { !closed.load(ordering: .relaxed) }

    func sendRaw(_ data: Data) async throws {
        let n = target.count + data.count
        guard n <= Tsumux.maxPayload else { return }
        let start = try writer.withLock { w -> Bool in
            if let e = w.error { throw e }
            if w.queue.count < Self.maxQueue {
                w.queue.append(UInt8(n >> 8))
                w.queue.append(UInt8(n & 0xff))
                w.queue.append(target)
                w.queue.append(data)
            }
            defer { w.running = true }
            return !w.running
        }
        if start { Task { await self.writeLoop() } }
    }

    private func writeLoop() async {
        while true {
            let out = writer.withLock { w -> Data? in
                guard !w.queue.isEmpty, w.error == nil else {
                    w.running = false
                    return nil
                }
                defer { w.queue = Data() }
                return w.queue
            }
            guard let out else { return }
            do { try await stream.write(out) } catch {
                writer.withLock { $0.error = error }
            }
        }
    }

    func receiveRaw() async throws -> Data? {
        var buf = carry.withLock { c in
            defer { c = Data() }
            return c
        }
        do {
            while true {
                if buf.count >= 2 {
                    let n = Int(buf[buf.startIndex]) << 8 | Int(buf[buf.startIndex + 1])
                    if buf.count >= 2 + n {
                        let msg = buf.subdata(in: (buf.startIndex + 2)..<(buf.startIndex + 2 + n))
                        buf = buf.subdata(in: (buf.startIndex + 2 + n)..<buf.endIndex)
                        if let a = tsudokuAddressLength(msg) {
                            carry.withLock { $0 = buf }
                            return msg.subdata(in: a..<msg.count)
                        }
                        continue
                    }
                }
                guard let more = try await stream.read() else { return nil }
                buf.append(more)
            }
        } catch AnywhereError.proxy(.sudoku, .connectionClosed) {
            return nil
        }
    }

    func cancel() {
        guard !closed.exchange(true, ordering: .relaxed) else { return }
        stream.close()
    }
}
