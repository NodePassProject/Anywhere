//
//  TsudokuMux.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import Foundation
import Synchronization

nonisolated enum Tsumux {
    static let data: UInt8 = 0x00, open: UInt8 = 0x01, fin: UInt8 = 0x02, reset: UInt8 = 0x03
    static let window: UInt8 = 0x04, dgram: UInt8 = 0x05, ping: UInt8 = 0x06, pong: UInt8 = 0x07

    static let kindStream: UInt8 = 0x00
    static let kindDatagram: UInt8 = 0x01

    static let maxPayload = 16 << 10
    static let initialWindow = 256 << 10
    static let maxWindow = 16 << 20
    static let batchSize = 64 << 10
    static let dgramQueue = 64 << 10
    static let maxUrgent = 1 << 20
    static let dgramBacklog = 128

    static let second: Int64 = 1_000_000_000
    static let tickMin = 10 * second
    static let probeAfter = 10 * second
    static let silentPing = 120 * second
    static let pongTimeout = 30 * second
    static let retireAfter = 60 * second

    static let reset_ = TsudokuError.violation("tsumux: stream reset")
    static let violation = TsudokuError.violation("tsumux: protocol violation")
    static let silent = TsudokuError.violation("tsumux: no reply from the server")

    static func now() -> Int64 { Int64(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) }

    static func appendFrame(_ b: inout Data, _ type: UInt8, _ id: UInt32, _ p: Data = Data()) {
        let h = (type, UInt8(truncatingIfNeeded: id >> 24), UInt8(truncatingIfNeeded: id >> 16),
                 UInt8(truncatingIfNeeded: id >> 8), UInt8(truncatingIfNeeded: id),
                 UInt8(truncatingIfNeeded: p.count >> 8), UInt8(truncatingIfNeeded: p.count))
        withUnsafeBytes(of: h) { b.append(contentsOf: $0) }
        b.append(p)
    }

    static func uint32(_ v: Int) -> Data {
        Data([UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16),
              UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)])
    }

    static func bigEndian<T: FixedWidthInteger>(_ b: Data, _ at: Data.Index, as: T.Type) -> T {
        var v: T = 0
        for i in 0..<MemoryLayout<T>.size { v = v << 8 | T(b[at + i]) }
        return v
    }
}

nonisolated final class TsudokuSignal: Sendable {
    private struct State {
        var pending = false
        var waiter: CheckedContinuation<Void, Never>?
    }
    private let state = Mutex(State())

    func notify() {
        state.withLock { s -> CheckedContinuation<Void, Never>? in
            guard let w = s.waiter else {
                s.pending = true
                return nil
            }
            s.waiter = nil
            return w
        }?.resume()
    }

    func wait() async {
        await withCheckedContinuation { c in
            let now = state.withLock { s -> Bool in
                if s.pending {
                    s.pending = false
                    return true
                }
                s.waiter = c
                return false
            }
            if now { c.resume() }
        }
    }
}

// MARK: - Session

nonisolated final class TsumuxSession: Sendable {
    private let conn: TsudokuConn

    private struct State {
        var streams: [UInt32: TsumuxStream] = [:]
        var nextID: UInt32 = 1
        var error: Error?
        var retired = false
        var empty: Int64
    }
    private let state: Mutex<State>

    private struct Writer {
        var urgent = Data()
        var ready: [TsumuxStream] = []
        var queued: Set<UInt32> = []
    }
    private let writer = Mutex(Writer())
    private let wake = TsudokuSignal()

    private let done = Atomic<Bool>(false)
    let rtt = Atomic<Int64>(0)
    private let lastRecv: Atomic<Int64>
    private let pinged = Atomic<Int64>(0)
    private let busy = Atomic<Bool>(false)
    private let closing = Atomic<Int64>(0)
    private let keepalive = Mutex<Task<Void, Never>?>(nil)

    init(conn: TsudokuConn) {
        self.conn = conn
        let now = Tsumux.now()
        state = Mutex(State(empty: now))
        lastRecv = Atomic(now)
        Task { await self.readLoop() }
        Task { await self.writeLoop() }
        keepalive.withLock { $0 = Task { await self.keepaliveLoop() } }
    }

    var isDone: Bool { done.load(ordering: .acquiring) }

    func open(kind: UInt8, address: Data) throws -> TsumuxStream {
        let now = Tsumux.now()
        let (stream, end) = state.withLock { s -> (TsumuxStream?, Bool) in
            if s.error != nil || retire(&s, now) { return (nil, s.error == nil && s.streams.isEmpty) }
            let st = TsumuxStream(session: self, id: s.nextID, now: now)
            s.streams[s.nextID] = st
            s.nextID += 2
            return (st, false)
        }
        guard let stream else {
            if end { self.end() }
            throw TsudokuError.closed
        }
        var p = Data([kind])
        p.append(address)
        control(Tsumux.open, stream.id, p)
        return stream
    }

    func close() { fail(TsudokuError.closed) }

    private func fail(_ error: Error) {
        let streams = state.withLock { s -> [TsumuxStream]? in
            guard s.error == nil else { return nil }
            s.error = error
            defer { s.streams.removeAll() }
            return Array(s.streams.values)
        }
        guard let streams else { return }
        done.store(true, ordering: .releasing)
        conn.close()
        wake.notify()
        keepalive.withLock { $0?.cancel() }
        for st in streams { st.end(error) }
    }

    func remove(_ id: UInt32) {
        let end = state.withLock { s -> Bool in
            s.streams[id] = nil
            if s.streams.isEmpty { s.empty = Tsumux.now() }
            return s.retired && s.streams.isEmpty
        }
        if end { self.end() }
    }

    private func retire(_ s: inout State, _ now: Int64) -> Bool {
        if !s.retired && (now - lastRecv.load(ordering: .relaxed) > Tsumux.retireAfter ||
                          s.streams.isEmpty && now - s.empty > Tsumux.retireAfter) {
            s.retired = true
        }
        return s.retired
    }

    private func end() {
        let now = Tsumux.now()
        if closing.compareExchange(expected: 0, desired: now, ordering: .relaxed).exchanged {
            sendPing(now)
        }
    }

    // MARK: Writing

    func control(_ type: UInt8, _ id: UInt32, _ p: Data = Data()) {
        guard !isDone else { return }
        let abusive = writer.withLock { w -> Bool in
            Tsumux.appendFrame(&w.urgent, type, id, p)
            return w.urgent.count > Tsumux.maxUrgent
        }
        if abusive { fail(Tsumux.violation) }
        wake.notify()
    }

    func datagram(_ id: UInt32, _ p: Data) {
        guard !isDone else { return }
        writer.withLock { w in
            if w.urgent.count < Tsumux.dgramQueue { Tsumux.appendFrame(&w.urgent, Tsumux.dgram, id, p) }
        }
        wake.notify()
    }

    func schedule(_ st: TsumuxStream) {
        writer.withLock { w in
            if w.queued.insert(st.id).inserted { w.ready.append(st) }
        }
        wake.notify()
    }

    private func batch() -> Data {
        writer.withLock { w in
            var b = w.urgent
            w.urgent = Data()
            let end = b.count + Tsumux.batchSize
            if !w.ready.isEmpty { b.reserveCapacity(end + Tsumux.maxPayload + 7) }
            while b.count < end, !w.ready.isEmpty {
                let st = w.ready.removeFirst()
                if st.take(&b) {
                    w.ready.append(st)
                } else {
                    w.queued.remove(st.id)
                }
            }
            return b
        }
    }

    private func writeLoop() async {
        while true {
            await wake.wait()
            if isDone { return }
            probe()
            while true {
                let b = batch()
                if b.isEmpty { break }
                do {
                    try await conn.write(b)
                } catch {
                    fail(error)
                    return
                }
            }
        }
    }

    // MARK: Reading

    private func readLoop() async {
        var buf = Data()
        do {
            while true {
                let chunk = try await conn.read()
                if buf.isEmpty { buf = chunk } else { buf.append(chunk) }
                var i = buf.startIndex
                while buf.endIndex - i >= 7 {
                    let n = Int(buf[i + 5]) << 8 | Int(buf[i + 6])
                    guard n <= Tsumux.maxPayload else { throw Tsumux.violation }
                    guard buf.endIndex - i - 7 >= n else { break }
                    lastRecv.store(Tsumux.now(), ordering: .relaxed)
                    try handle(buf[i], Tsumux.bigEndian(buf, i + 1, as: UInt32.self), buf[(i + 7)..<(i + 7 + n)])
                    i += 7 + n
                }
                buf = i == buf.endIndex ? Data() : Data(buf[i...])
            }
        } catch {
            fail(error)
        }
    }

    private func handle(_ type: UInt8, _ id: UInt32, _ p: Data) throws {
        if type != Tsumux.ping && type != Tsumux.pong { busy.store(true, ordering: .relaxed) }
        switch type {
        case Tsumux.ping:
            control(Tsumux.pong, 0, Data(p))
            return
        case Tsumux.pong:
            if p.count == 8 {
                let t = Tsumux.bigEndian(p, p.startIndex, as: Int64.self)
                if t == pinged.load(ordering: .relaxed) { sampleRTT(Tsumux.now() - t) }
                if t == closing.load(ordering: .relaxed) { throw TsudokuError.closed }
            }
            return
        case Tsumux.open:
            throw Tsumux.violation
        case 0x80...:
            return
        case (Tsumux.pong + 1)...:
            throw Tsumux.violation
        default:
            break
        }
        guard let st = state.withLock({ $0.streams[id] }) else { return }
        switch type {
        case Tsumux.data:
            try st.receive(p)
        case Tsumux.fin:
            st.receiveFin()
        case Tsumux.reset:
            st.abort()
        case Tsumux.window:
            guard p.count == 4 else { throw Tsumux.violation }
            st.addCredit(Int(Tsumux.bigEndian(p, p.startIndex, as: UInt32.self)))
        default:
            st.receiveDatagram(p)
        }
    }

    private func sampleRTT(_ d: Int64) {
        let d = max(d, 1)
        let old = rtt.load(ordering: .relaxed)
        rtt.store(old == 0 ? d : (7 * old + d) / 8, ordering: .relaxed)
    }

    // MARK: Liveness

    private func keepaliveLoop() async {
        while !isDone {
            try? await Task.sleep(nanoseconds: UInt64(Tsumux.tickMin + Int64.random(in: 0..<Tsumux.tickMin)))
            if isDone || Task.isCancelled { return }
            check(Tsumux.now())
        }
    }

    private func check(_ now: Int64) {
        let recv = lastRecv.load(ordering: .relaxed), last = pinged.load(ordering: .relaxed)
        if last > recv && now - last > Tsumux.pongTimeout {
            fail(Tsumux.silent)
            return
        }
        if busy.exchange(false, ordering: .relaxed) || now - recv > Tsumux.silentPing {
            ping(now)
        }
        let end = state.withLock { s in s.error == nil && retire(&s, now) && s.streams.isEmpty }
        if end { self.end() }
    }

    private func probe() {
        let now = Tsumux.now()
        if pinged.load(ordering: .relaxed) == 0 || now - lastRecv.load(ordering: .relaxed) > Tsumux.probeAfter {
            ping(now)
        }
    }

    private func ping(_ now: Int64) {
        if pinged.load(ordering: .relaxed) <= lastRecv.load(ordering: .relaxed) { sendPing(now) }
    }

    private func sendPing(_ now: Int64) {
        pinged.store(now, ordering: .relaxed)
        var p = Tsumux.uint32(Int(now >> 32))
        p.append(Tsumux.uint32(Int(now & 0xffff_ffff)))
        control(Tsumux.ping, 0, p)
    }
}

// MARK: - Stream

nonisolated final class TsumuxStream: Sendable {
    let id: UInt32
    private let session: TsumuxSession

    private struct State {
        var buf = Data()
        var unacked = 0
        var window = Tsumux.initialWindow
        var epoch: Int64
        var credit = Tsumux.initialWindow
        var out = Data()
        var taken = 0
        var readError: Error?
        var writeError: Error?
        var finSent = false
        var finRecv = false
        var closed = false
        var datagrams: [Data] = []

        mutating func end(_ error: Error) {
            if readError == nil && !finRecv { readError = error }
            if writeError == nil { writeError = error }
            out = Data()
        }
    }
    private let state: Mutex<State>
    private let readable = TsudokuSignal()
    private let writable = TsudokuSignal()

    fileprivate init(session: TsumuxSession, id: UInt32, now: Int64) {
        self.session = session
        self.id = id
        state = Mutex(State(epoch: now))
    }

    func read() async throws -> Data? {
        while true {
            let (data, inc) = try state.withLock { s -> (Data?, Int) in
                if !s.buf.isEmpty {
                    let d = s.buf
                    s.buf = Data()
                    return (d, consumed(&s, d.count))
                }
                if let e = s.readError { throw e }
                return (s.finRecv ? Data() : nil, 0)
            }
            if inc > 0 { session.control(Tsumux.window, id, Tsumux.uint32(inc)) }
            if let data { return data.isEmpty ? nil : data }
            await readable.wait()
        }
    }

    private func consumed(_ s: inout State, _ n: Int) -> Int {
        s.unacked += n
        guard s.unacked >= s.window / 4 else { return 0 }
        var inc = s.unacked
        s.unacked = 0
        let now = Tsumux.now()
        if s.window < Tsumux.maxWindow && Double(now - s.epoch) * Double(s.window) < Double(inc) * 2 * Double(session.rtt.load(ordering: .relaxed)) {
            inc += s.window
            s.window *= 2
        }
        s.epoch = now
        return inc
    }

    func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        let ready = try state.withLock { s -> Bool in
            if let e = s.writeError { throw e }
            s.out = data
            s.taken = 0
            return s.credit > 0
        }
        if ready { session.schedule(self) }
        while true {
            await writable.wait()
            let finished = try state.withLock { s -> Bool in
                if let e = s.writeError {
                    s.out = Data()
                    throw e
                }
                return s.out.isEmpty
            }
            if finished { return }
        }
    }

    fileprivate func take(_ b: inout Data) -> Bool {
        state.withLock { s in
            let n = min(s.out.count - s.taken, s.credit, Tsumux.maxPayload)
            guard n > 0 else { return false }
            let start = s.out.startIndex + s.taken
            Tsumux.appendFrame(&b, Tsumux.data, id, s.out[start..<(start + n)])
            s.taken += n
            s.credit -= n
            if s.taken == s.out.count {
                s.out = Data()
                writable.notify()
                return false
            }
            return s.credit > 0
        }
    }

    func closeWrite() {
        let done = state.withLock { s -> Bool? in
            guard s.writeError == nil else { return nil }
            s.writeError = TsudokuError.closed
            s.finSent = true
            return s.finRecv
        }
        guard let done else { return }
        session.control(Tsumux.fin, id)
        if done { session.remove(id) }
    }

    func close() {
        let frame = state.withLock { s -> UInt8?? in
            guard !s.closed else { return nil }
            s.closed = true
            let graceful = s.finRecv, finSent = s.finSent
            s.end(TsudokuError.closed)
            s.buf = Data()
            s.datagrams = []
            return !graceful ? Tsumux.reset : !finSent ? Tsumux.fin : .some(nil)
        }
        guard let frame else { return }
        readable.notify()
        writable.notify()
        if let frame { session.control(frame, id) }
        session.remove(id)
    }

    func end(_ error: Error) {
        state.withLock { $0.end(error) }
        readable.notify()
        writable.notify()
    }

    fileprivate func receive(_ p: Data) throws {
        try state.withLock { s in
            if s.closed { return }
            if s.finRecv || s.buf.count + p.count > s.window { throw Tsumux.violation }
            s.buf.append(p)
        }
        readable.notify()
    }

    fileprivate func receiveFin() {
        let done = state.withLock { s -> Bool in
            s.finRecv = true
            return s.finSent
        }
        readable.notify()
        if done { session.remove(id) }
    }

    fileprivate func addCredit(_ n: Int) {
        let pending = state.withLock { s -> Bool in
            s.credit += n
            return s.out.count > s.taken
        }
        if pending { session.schedule(self) }
    }

    fileprivate func abort() {
        end(Tsumux.reset_)
        session.remove(id)
    }

    fileprivate func receiveDatagram(_ p: Data) {
        let queued = state.withLock { s -> Bool in
            guard !s.closed, s.datagrams.count < Tsumux.dgramBacklog else { return false }
            s.datagrams.append(Data(p))
            return true
        }
        if queued { readable.notify() }
    }

    func readDatagram() async throws -> Data? {
        while true {
            let d = try state.withLock { s -> Data?? in
                if !s.datagrams.isEmpty { return s.datagrams.removeFirst() }
                if let e = s.readError { throw e }
                return s.finRecv ? .some(nil) : nil
            }
            if let d { return d }
            await readable.wait()
        }
    }

    func writeDatagram(_ p: Data) throws {
        guard p.count <= Tsumux.maxPayload else { throw TsudokuError.violation("tsumux: datagram too large") }
        if let e = state.withLock({ $0.writeError }) { throw e }
        session.datagram(id, p)
    }
}

// MARK: - Pool

nonisolated final class TsumuxPool: Sendable {
    private let dial: @Sendable () async throws -> TsudokuConn
    private let slots = [TsudokuSlot<TsumuxSession>(), TsudokuSlot<TsumuxSession>()]
    private let next = Atomic<Int>(0)

    init(dial: @escaping @Sendable () async throws -> TsudokuConn) {
        self.dial = dial
    }

    func open(kind: UInt8, address: Data) async throws -> TsumuxStream {
        let slot = slots[next.add(1, ordering: .relaxed).newValue % slots.count]
        let dial: @Sendable () async throws -> TsumuxSession = { [dial] in TsumuxSession(conn: try await dial()) }
        let session = try await slot.get(replacing: nil, dial)
        do {
            return try session.open(kind: kind, address: address)
        } catch {
            return try await slot.get(replacing: session, dial).open(kind: kind, address: address)
        }
    }

    func closeAll() {
        for slot in slots { slot.close() }
    }
}

nonisolated extension TsumuxSession: TsudokuDialed {}

nonisolated protocol TsudokuDialed: AnyObject, Sendable {
    var isDone: Bool { get }
    func close()
}

nonisolated final class TsudokuSlot<T: TsudokuDialed>: Sendable {
    private struct State {
        var value: T?
        var dialing: Task<T, Error>?
        var closed = false
    }
    private let state = Mutex(State())

    func get(replacing old: T?, _ dial: @escaping @Sendable () async throws -> T) async throws -> T {
        let (live, dialing) = try state.withLock { s -> (T?, Task<T, Error>?) in
            if s.closed { throw TsudokuError.closed }
            if let current = s.value, current !== old, !current.isDone { return (current, nil) }
            if let dialing = s.dialing { return (nil, dialing) }
            let dialing = Task { try await dial() }
            s.dialing = dialing
            return (nil, dialing)
        }
        guard let task = dialing else { return live! }
        let result = await task.result
        let closed = state.withLock { s -> Bool in
            if s.dialing == task {
                s.dialing = nil
                if case .success(let value) = result { s.value = value }
            }
            return s.closed
        }
        let value = try result.get()
        if closed {
            value.close()
            throw TsudokuError.closed
        }
        return value
    }

    func close() {
        let (value, dialing) = state.withLock { s in
            s.closed = true
            defer { s.value = nil; s.dialing = nil }
            return (s.value, s.dialing)
        }
        value?.close()
        dialing?.cancel()
    }
}
