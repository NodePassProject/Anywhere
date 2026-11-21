//
//  QUICConnectionCore.swift
//  Anywhere
//
//  Created by NodePassProject on 4/11/26.
//

import Foundation
import Synchronization
import Network
import AnywhereQUIC

nonisolated private let logger = AnywhereLogger(category: "QUICConnection")

// MARK: - QUICPacketObfuscator

package nonisolated protocol QUICPacketObfuscator: AnyObject, Sendable {
    func seal(_ packet: UnsafeRawBufferPointer) -> [Data]
    func open(_ datagram: Data) -> Data?
}

package nonisolated protocol QUICPreludeCapable: QUICPacketObfuscator {
    func makePrelude() throws -> Data
}

// MARK: - QUICConnection

package nonisolated final class QUICConnectionCore: QUICPublishingState {
    package weak var owner: QUICConnection?
    package var publications: [@Sendable () -> Void] = []

    package func publish(_ action: @escaping @Sendable () -> Void) { publications.append(action) }

    package enum Phase: CustomStringConvertible, PhaseTransitionable {
        case idle, connecting, handshaking, connected, closed

        package var description: String {
            switch self {
            case .idle: "idle"
            case .connecting: "connecting"
            case .handshaking: "handshaking"
            case .connected: "connected"
            case .closed: "closed"
            }
        }

        package static func canTransition(from old: Phase, to new: Phase) -> Bool {
            switch (old, new) {
            case (.idle, .connecting),
                 (.connecting, .handshaking),
                 (.handshaking, .connected):
                return true
            case (_, .closed):
                return old != .closed
            default:
                return false
            }
        }
    }

    // MARK: Properties

    package let host: String
    package let port: UInt16
    package let serverName: String
    package let alpn: [String]
    package let tuning: QUICTuning
    package let directMaxUDPPayload: Int

    package let transport: QUICDatagramTransport?

    package let obfuscator: QUICPacketObfuscator?

    package let serverKeyPin: QUICServerKeyPin?

    package let executor: BridgeExecutor

    package private(set) var phase: Phase = .idle

    @discardableResult
    package func transition(to new: Phase) -> Bool {
        let old = phase
        guard Phase.transition(&phase, to: new) else {
            if new != .closed {
                logger.error(.quic, "Invalid transition: \(old) → \(new)", subject: host)
            }
            return false
        }
        return true
    }

    package var engine: AnywhereQUIC.QUICConnection?

    package var eventBuffer: [QUICEvent] = []

    package var flushScheduled = false

    package var carrier: QUICDatagramCarrier?

    package var rootTask: Task<Void, Never>?

    package var transportSealContinuation: AsyncStream<Data>.Continuation?

    package var localAddr = sockaddr_storage()
    package var remoteAddr = sockaddr_storage()
    package var addrLen: Int = MemoryLayout<sockaddr_in>.size

    // MARK: Migration state

    package enum Migration: PhaseTransitionable {
        case none
        case proactiveProbing(target: QUICDatagramCarrier, localAddr: sockaddr_storage)
        case proactiveValidating(target: QUICDatagramCarrier, localAddr: sockaddr_storage)
        case reactiveValidating(localAddr: sockaddr_storage)

        package var label: String {
            switch self {
            case .none: "none"
            case .proactiveProbing: "proactiveProbing"
            case .proactiveValidating: "proactiveValidating"
            case .reactiveValidating: "reactiveValidating"
            }
        }

        package static func canTransition(from old: Migration, to new: Migration) -> Bool {
            switch (old, new) {
            case (_, .none),
                 (.none, .proactiveProbing),
                 (.none, .reactiveValidating),
                 (.proactiveProbing, .proactiveValidating):
                return true
            default:
                return false
            }
        }
    }
    package var migration: Migration = .none
    package var migrationCounter: UInt8 = 0
    package var migrationFailures = 0
    package static let maxMigrationFailures = 3
    package var proactiveDeadlineToken: DeadlineToken?
    package static let proactiveReadyTimeout: TimeInterval = 5

    package var retransmitTimer: BridgeDeadlineTimer?

    package var coarseTimerToken: DeadlineToken?

    package static let coarseTimeoutHorizon: UInt64 = 5_000_000_000
    package static let promptTimeoutHorizon: UInt64 = 1_000_000_000

    package var connectContinuation: CheckedContinuation<Void, Error>?

    package var dialAttempt: ConnectionMetrics.Attempt?

    package typealias StreamTerminationCause = QUICConnection.StreamTerminationCause
    package let handlers: QUICHandlerStore
    package var usesBrutalCC = false

    package let datagramsEnabled: Bool
    package static let maxDatagramFrameSize: UInt64 = 65535

    package var streamSendQueues: [Int64: StreamSendQueue] = [:]
    package var blockedStreams: Set<Int64> = []

    package final class StreamSendChunk {
        package let data: Data
        package let fin: Bool
        package var offset = 0
        package var continuation: CheckedContinuation<Void, Error>?

        package init(data: Data, fin: Bool, continuation: CheckedContinuation<Void, Error>?) {
            self.data = data
            self.fin = fin
            self.continuation = continuation
        }
    }

    package final class StreamSendQueue {
        package var chunks: [StreamSendChunk] = []
        package var finQueued = false
        package var isFailed = false

        package func append(_ chunk: StreamSendChunk) {
            chunks.append(chunk)
            if chunk.fin { finQueued = true }
        }

        package func fail() -> [CheckedContinuation<Void, Error>] {
            isFailed = true
            let continuations = chunks.compactMap(\.continuation)
            chunks.removeAll()
            return continuations
        }
    }

    package struct PendingDatagram {
        package let data: Data
        package let latch: DatagramBatchLatch?
    }
    package var pendingDatagrams: [PendingDatagram] = []
    package static let maxPendingDatagrams = 1024
    package static let maxQueuedTransportDatagrams = 512

    package final class DatagramBatchLatch {
        private var remaining: Int
        private var firstError: Error?
        private var continuation: CheckedContinuation<Void, Error>?

        package init(count: Int, continuation: CheckedContinuation<Void, Error>) {
            self.remaining = count
            self.continuation = continuation
        }

        package func settle(_ error: Error?) {
            if let error, firstError == nil { firstError = error }
            remaining -= 1
            guard remaining <= 0, let continuation else { return }
            self.continuation = nil
            if let firstError { continuation.resume(throwing: firstError) } else { continuation.resume() }
        }
    }
    package var didWarnDatagramOverflow = false

    package static let maxUDPPayload = 1452
    package static let chainedMaxUDPPayload = 1200

    package final class DatagramStage {
        package typealias Run = (carrier: QUICDatagramCarrier?, datagrams: [Data])

        private static let packetsPerChunk = 16
        private let packetCapacity: Int
        private let chunkCapacity: Int
        private var chunk: UnsafeMutableRawPointer?
        private var used = 0
        private var staged: [(range: Range<Int>, carrier: QUICDatagramCarrier?)] = []
        private var runs: [Run] = []

        package init(packetCapacity: Int) {
            self.packetCapacity = packetCapacity
            chunkCapacity = packetCapacity * Self.packetsPerChunk
        }

        deinit {
            free(chunk)
        }

        package func write(_ body: (UnsafeMutableBufferPointer<UInt8>) -> QUICOutgoingDatagram?) -> QUICOutgoingDatagram? {
            if used + packetCapacity > chunkCapacity { seal() }
            let base = chunk ?? allocateChunk()
            return body(UnsafeMutableRawBufferPointer(start: base + used, count: packetCapacity).bindMemory(to: UInt8.self))
        }

        package func commit(_ count: Int, to carrier: QUICDatagramCarrier?) {
            staged.append((used..<used + count, carrier))
            used += count
        }

        package func takeRuns() -> [Run] {
            seal()
            let result = runs
            runs = []
            return result
        }

        private func allocateChunk() -> UnsafeMutableRawPointer {
            let chunk = malloc(chunkCapacity)!
            self.chunk = chunk
            return chunk
        }

        private func seal() {
            guard let chunk, !staged.isEmpty else { return }
            let data = Data(bytesNoCopy: chunk, count: used, deallocator: .free)
            self.chunk = nil
            used = 0
            for entry in staged {
                let datagram = data[entry.range]
                if let last = runs.last, last.carrier === entry.carrier {
                    runs[runs.count - 1].datagrams.append(datagram)
                } else {
                    runs.append((entry.carrier, [datagram]))
                }
            }
            staged.removeAll(keepingCapacity: true)
        }
    }

    package var outbound: DatagramStage?

    package static let pmtudProbes: [UInt16] = [1350, 1400, 1452]

    package init(
        host: String,
        port: UInt16,
        serverName: String? = nil,
        alpn: [String],
        datagramsEnabled: Bool = false,
        tuning: QUICTuning,
        obfuscator: QUICPacketObfuscator? = nil,
        serverKeyPin: QUICServerKeyPin? = nil,
        directMaxUDPPayload: Int = QUICConnectionCore.maxUDPPayload,
        transport: QUICDatagramTransport? = nil,
        handlers: QUICHandlerStore,
        executor: BridgeExecutor
    ) {
        self.handlers = handlers
        self.executor = executor
        self.host = host
        self.port = port
        self.serverName = serverName ?? host
        self.alpn = alpn
        self.datagramsEnabled = datagramsEnabled
        self.tuning = tuning
        self.obfuscator = obfuscator
        self.serverKeyPin = serverKeyPin
        self.directMaxUDPPayload = directMaxUDPPayload
        self.transport = transport
    }

    deinit {
        rootTask?.cancel()
        retransmitTimer?.cancel()
        coarseTimerToken?.cancel()
        proactiveDeadlineToken?.cancel()
    }

    package var lastScheduledExpiry: UInt64 = 0

    package func currentTimestamp() -> QUICInstant {
        QUICInstant(nanoseconds: MonotonicClock.nanoseconds)
    }

    package func quicPath(local: sockaddr_storage) -> QUICPath {
        QUICPath(
            local: QUICSocketAddress(local, length: addrLen),
            remote: QUICSocketAddress(remoteAddr, length: addrLen)
        )
    }
}
