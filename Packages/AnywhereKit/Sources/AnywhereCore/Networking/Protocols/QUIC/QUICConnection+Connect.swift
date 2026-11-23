//
//  QUICConnection+Connect.swift
//  Anywhere
//
//  Created by NodePassProject on 7/18/26.
//

import Foundation
import Synchronization
import AnywhereQUIC

private struct WeakConnectionBox: Sendable {
    weak var value: QUICConnection?
}

extension QUICConnectionCore {

    // MARK: Connect

    package func finishConnect(_ error: Error?) {
        guard let continuation = connectContinuation else { return }
        connectContinuation = nil
        if let error { continuation.resume(throwing: error) } else { continuation.resume() }
    }

    // MARK: UDP

    package func setupUDP(candidates: [SocketAddress]) {
        if let transport {
            setupTunnelTransport(transport: transport)
        } else {
            setupDirectCarrier(candidates: candidates)
        }
    }

    package func setupDirectCarrier(candidates: [SocketAddress]) {
        do {
            guard let candidate = candidates.first, let wildcard = SocketAddress.wildcard(family: candidate.family) else {
                throw AnywhereError.quic(.connectionFailed(detail: "DNS lookup failed for \(host)"))
            }
            addrLen = Int(candidate.length)
            remoteAddr = candidate.storage
            localAddr = wildcard.storage
            let carrier = QUICDatagramCarrier(obfuscator: obfuscator, executor: executor)
            let remote = remoteAddr
            var local = localAddr
            try carrier.connect(remoteAddr: remote, localAddr: &local)
            localAddr = local
            self.carrier = carrier
            try initializeQUIC()
            transition(to: .handshaking)
            armActiveCarrier(carrier, localAddr: localAddr)
            writeToUDP()
            rescheduleTimer()
        } catch {
            performTeardown(error: error)
        }
    }

    package func setupTunnelTransport(transport: QUICDatagramTransport) {
        do {
            configurePlaceholderAddrs()
            try initializeQUIC()
            transition(to: .handshaking)
            startTransportIO(transport: transport)
            writeToUDP()
            rescheduleTimer()
        } catch {
            performTeardown(error: error)
        }
    }

    package func startTransportIO(transport: QUICDatagramTransport) {
        let localAddr = self.localAddr
        let obfuscator = self.obfuscator

        var sealStream: AsyncStream<Data>?
        if obfuscator != nil {
            let (stream, continuation) = AsyncStream.makeStream(
                of: Data.self,
                bufferingPolicy: .bufferingOldest(Self.maxQueuedTransportDatagrams)
            )
            transportSealContinuation = continuation
            sealStream = stream
        }

        let host = WeakConnectionBox(value: owner)
        rootTask = Task {
            await Self.runTransportDriver(
                host: host, transport: transport, obfuscator: obfuscator,
                sealStream: sealStream, localAddr: localAddr
            )
        }
    }

    @concurrent
    private static func runTransportDriver(
        host: WeakConnectionBox,
        transport: QUICDatagramTransport,
        obfuscator: QUICPacketObfuscator?,
        sealStream: AsyncStream<Data>?,
        localAddr: sockaddr_storage
    ) async {
        await withDiscardingTaskGroup { group in
            group.addTask {
                await Self.runTransportReceiveLoop(
                    host: host,
                    transport: transport,
                    obfuscator: obfuscator,
                    localAddr: localAddr
                )
            }
            if let sealStream, let obfuscator {
                group.addTask {
                    await Self.runTransportSealPump(transport: transport, stream: sealStream, obfuscator: obfuscator)
                }
            }
        }
    }

    private static func runTransportReceiveLoop(
        host: WeakConnectionBox,
        transport: QUICDatagramTransport,
        obfuscator: QUICPacketObfuscator?,
        localAddr: sockaddr_storage
    ) async {
        do {
            while true {
                guard let data = try await transport.receiveDatagram() else {
                    host.value?.update { $0.handleTransportClosed(nil) }
                    return
                }
                guard !data.isEmpty else { continue }
                var packet = data
                if let obfuscator {
                    guard let opened = obfuscator.open(data) else { continue }
                    packet = opened
                }
                let datagram = packet
                host.value?.update { $0.handleReceivedPacket(datagram, localAddr: localAddr) }
            }
        } catch {
            host.value?.update { $0.handleTransportClosed(error) }
        }
    }

    private static func runTransportSealPump(
        transport: QUICDatagramTransport, stream: AsyncStream<Data>, obfuscator: QUICPacketObfuscator
    ) async {
        for await raw in stream {
            let wireDatagrams = raw.withUnsafeBytes { obfuscator.seal($0) }
            for wire in wireDatagrams { transport.sendDatagram(wire) }
        }
    }

    package func handleTransportClosed(_ error: Error?) {
        let err = error ?? AnywhereError.quic(.closed(graceful: false))
        finishConnect(err)
        close(error: err)
    }

    package func configurePlaceholderAddrs() {
        addrLen = MemoryLayout<sockaddr_in>.size
        withUnsafeMutablePointer(to: &remoteAddr) { storage in
            storage.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                sin.pointee = sockaddr_in()
                sin.pointee.sin_len = UInt8(addrLen)
                sin.pointee.sin_family = sa_family_t(AF_INET)
                sin.pointee.sin_port = port.bigEndian
                sin.pointee.sin_addr.s_addr = UInt32(0x7f000001).bigEndian  // 127.0.0.1
            }
        }
        withUnsafeMutablePointer(to: &localAddr) { storage in
            storage.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                sin.pointee = sockaddr_in()
                sin.pointee.sin_len = UInt8(addrLen)
                sin.pointee.sin_family = sa_family_t(AF_INET)
                sin.pointee.sin_addr.s_addr = INADDR_ANY
            }
        }
    }

    package func closeCarrier() {
        carrier?.close()
        carrier = nil
        setMigration(.none)
    }

    // MARK: QUIC engine

    package func initializeQUIC() throws {
        let tls = QUICTLSHandler(serverName: serverName, alpn: alpn, serverKeyPin: serverKeyPin)
        let payloadSize = transport != nil ? Self.chainedMaxUDPPayload : directMaxUDPPayload
        var probes = Self.pmtudProbes.filter { $0 <= payloadSize }
        if let maximumProbe = UInt16(exactly: payloadSize),
           maximumProbe > UInt16(Self.chainedMaxUDPPayload),
           !probes.contains(maximumProbe) {
            probes.append(maximumProbe)
        }
        let settings = QUICSettings(
            maxSendUDPPayloadSize: payloadSize,
            handshakeTimeout: .nanoseconds(Int64(tuning.handshakeTimeout)),
            maxStreamWindow: tuning.maxStreamWindow,
            maxConnectionWindow: tuning.maxWindow,
            ackThreshold: tuning.ackThreshold,
            pmtudProbes: probes,
            isPMTUDEnabled: transport == nil,
            keepAliveTimeout: .nanoseconds(Int64(tuning.keepAliveTimeout)),
            maxStreamSendBufferSize: Self.maxStreamSendBufferSize,
            localConnectionIDLength: 16,
            maxPendingDatagrams: Self.maxPendingDatagrams
        )
        let parameters = QUICTransportParameters(
            maxIdleTimeout: .nanoseconds(Int64(tuning.maxIdleTimeout)),
            initialMaxData: tuning.initialMaxData,
            initialMaxStreamDataBidirectionalLocal: tuning.initialMaxStreamDataBidiLocal,
            initialMaxStreamDataBidirectionalRemote: tuning.initialMaxStreamDataBidiRemote,
            initialMaxStreamDataUnidirectional: tuning.initialMaxStreamDataUni,
            initialMaxStreamsBidirectional: tuning.initialMaxStreamsBidi,
            initialMaxStreamsUnidirectional: tuning.initialMaxStreamsUni,
            isActiveMigrationDisabled: !migrationEnabled,
            maxDatagramFrameSize: datagramsEnabled ? Self.maxDatagramFrameSize : 0
        )
        let controller = tuning.makeCongestionController()
        usesBrutalCC = controller is QUICBrutalCongestionController
        let engine = AnywhereQUIC.QUICConnection(
            settings: settings,
            transportParameters: parameters,
            destinationID: .random(length: 16),
            path: quicPath(local: localAddr),
            tls: tls,
            congestionController: controller,
            now: currentTimestamp()
        )
        self.engine = engine
        retransmitTimer = makeRetransmitTimer()
        outbound = DatagramStage(packetCapacity: engine.settings.maxSendUDPPayloadSize)
    }
}
