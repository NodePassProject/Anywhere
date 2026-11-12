//
//  ProxyClient+Tsudoku.swift
//  Anywhere
//
//  Created by saba-futai on 11/10/26.
//

import Foundation
import Synchronization

extension ProxyClient {
    func connectWithTsudoku(_ request: ProxyRequest, _ sudoku: SudokuConfiguration) async throws -> ProxyConnection {
        let udp = request.network == .udp
        let address = udp ? Data() : try SudokuAddress.encode(host: request.host, port: request.port)
        let target = udp ? try SudokuAddress.encode(host: request.host, port: request.port) : Data()

        if let tunnel {
            let route = TsudokuRoute(configuration, directDialHost: directDialHost, tunnel: tunnel, parentChain: parentChain)
            var ht: TsudokuHTTPHT?
            var session: TsumuxSession?
            do {
                let client = try TsudokuClient(serverKey: sudoku.serverKey, privateKey: sudoku.key, paddingRate: sudoku.paddingRate)
                ht = sudoku.httpht ? try TsudokuHTTPHT(sudoku, route: route) : nil
                let s = TsumuxSession(conn: try await TsudokuNode.dial(route, ht, client))
                session = s
                let stream = try s.open(kind: udp ? Tsumux.kindDatagram : Tsumux.kindStream, address: address)
                return try await TsumuxConnection.make(stream, target: target, initialData: request.initialData) { [ht] in
                    s.close()
                    ht?.close()
                }
            } catch {
                session?.close()
                ht?.close()
                route.close()
                throw error
            }
        }

        guard let node = try TsudokuNodes.shared.node(for: configuration, sudoku, directDialHost: directDialHost) else {
            throw AnywhereError.proxy(.sudoku, .notReady)
        }
        let native = (configuration.chain ?? []).isEmpty && !sudoku.httpht
        if native && (udp ? sudoku.udp != .off : sudoku.udp == .force) {
            if udp {
                let c = TsudokuQUICDatagrams(stream: try await node.quic.open(Data([Tsumux.kindDatagram])), target: target)
                return try await c.sending(request.initialData)
            }
            let stream = try await node.quic.open(Data([Tsumux.kindStream]) + address + (request.initialData ?? Data()))
            return TsudokuQUICConnection(stream)
        }
        let stream = try await node.pool.open(kind: udp ? Tsumux.kindDatagram : Tsumux.kindStream, address: address)
        return try await TsumuxConnection.make(stream, target: target, initialData: request.initialData)
    }
}

// MARK: - Node

nonisolated final class TsudokuNode: Sendable {
    let client: TsudokuClient
    let pool: TsumuxPool
    let quic: TsudokuQUIC
    private let ht: TsudokuHTTPHT?

    init(configuration: ProxyConfiguration, _ sudoku: SudokuConfiguration, directDialHost: String) throws {
        let client = try TsudokuClient(serverKey: sudoku.serverKey, privateKey: sudoku.key, paddingRate: sudoku.paddingRate)
        let route = TsudokuRoute(configuration, directDialHost: directDialHost)
        let ht = sudoku.httpht ? try TsudokuHTTPHT(sudoku, route: route) : nil
        self.client = client
        self.ht = ht
        pool = TsumuxPool { try await TsudokuNode.dial(route, ht, client) }
        quic = TsudokuQUIC(host: directDialHost, port: configuration.serverPort, client: client)
    }

    static func dial(_ route: TsudokuRoute, _ ht: TsudokuHTTPHT?, _ client: TsudokuClient) async throws -> TsudokuConn {
        let transport = if let ht { ht.dial() } else { try await route.connect() }
        do {
            return try TsudokuConn(client: client, transport: transport)
        } catch {
            transport.cancel()
            throw error
        }
    }

    func close() {
        pool.closeAll()
        quic.close()
        ht?.close()
    }
}

nonisolated final class TsudokuNodes: TransportPool {
    static let shared = TsudokuNodes()

    private struct Key: Hashable {
        let serverAddress: String
        let serverPort: UInt16
        let directDialHost: String
        let outbound: Outbound
        let chain: [ProxyConfiguration]
    }
    private struct State {
        var nodes: [Key: TsudokuNode] = [:]
        var sealed = false
    }
    private let state = Mutex(State())

    func node(for configuration: ProxyConfiguration, _ sudoku: SudokuConfiguration, directDialHost: String) throws -> TsudokuNode? {
        let key = Key(
            serverAddress: configuration.serverAddress, serverPort: configuration.serverPort,
            directDialHost: directDialHost, outbound: configuration.outbound, chain: configuration.chain ?? []
        )
        return try state.withLock { s in
            if let node = s.nodes[key] { return node }
            guard !s.sealed else { return nil }
            let node = try TsudokuNode(configuration: configuration, sudoku, directDialHost: directDialHost)
            s.nodes[key] = node
            return node
        }
    }

    func seal() { state.withLock { $0.sealed = true } }

    func unseal() { state.withLock { $0.sealed = false } }

    func reclaim() {
        let nodes = state.withLock { s in
            defer { s.nodes.removeAll() }
            return Array(s.nodes.values)
        }
        for node in nodes { node.close() }
    }
}

// MARK: - Connections

nonisolated final class TsumuxConnection: ProxyConnection {
    private let stream: TsumuxStream
    private let target: Data?
    private let onClose: (@Sendable () -> Void)?
    private let closed = Atomic<Bool>(false)

    private init(_ stream: TsumuxStream, target: Data?, onClose: (@Sendable () -> Void)?) {
        self.stream = stream
        self.target = target
        self.onClose = onClose
    }

    static func make(
        _ stream: TsumuxStream, target: Data, initialData: Data?, onClose: (@Sendable () -> Void)? = nil
    ) async throws -> TsumuxConnection {
        let c = TsumuxConnection(stream, target: target.isEmpty ? nil : target, onClose: onClose)
        if let initialData, !initialData.isEmpty {
            do { try await c.sendRaw(initialData) } catch {
                c.cancel()
                throw error
            }
        }
        return c
    }

    var deliversDatagrams: Bool { target != nil }

    var isConnected: Bool { !closed.load(ordering: .relaxed) }

    func sendRaw(_ data: Data) async throws {
        guard let target else { return try await stream.write(data) }
        try stream.writeDatagram(target + data)
    }

    func receiveRaw() async throws -> Data? {
        do {
            guard target != nil else { return try await stream.read() }
            while let d = try await stream.readDatagram() {
                if let n = tsudokuAddressLength(d) { return Data(d.dropFirst(n)) }
            }
            return nil
        } catch AnywhereError.proxy(.sudoku, .connectionClosed) {
            return nil
        }
    }

    func cancel() {
        guard !closed.exchange(true, ordering: .relaxed) else { return }
        stream.close()
        onClose?()
    }
}

nonisolated func tsudokuAddressLength(_ b: Data) -> Int? {
    guard let t = b.first else { return nil }
    let n: Int
    switch t {
    case 0x01: n = 7
    case 0x04: n = 19
    case 0x03:
        guard b.count > 1 else { return nil }
        n = 4 + Int(b[b.startIndex + 1])
    default: return nil
    }
    return b.count >= n ? n : nil
}
