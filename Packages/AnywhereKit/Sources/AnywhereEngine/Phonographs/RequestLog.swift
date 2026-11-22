//
//  RequestLog.swift
//  Anywhere
//
//  Created by NodePassProject on 5/18/26.
//

import Foundation
import Synchronization
import AnywhereIP
import AnywhereCore

package nonisolated final class RequestLog: Sendable {
    package typealias Entry = TunnelRequestEntry

    package final class Record: Sendable {
        package let id = UUID()
        private let timestamp: CFAbsoluteTime
        private let `protocol`: TunnelRequestProtocol
        private let port: UInt16
        private let defaultRouteTarget: RouteTarget
        private let device: RemoteDeviceRegistry.Device?
        private let deviceAddress: String?
        private let closedCount: ClosedCount

        private struct Detail {
            var process: TunnelRequestProcess?
            var host: String
            var routeTarget: RouteTarget
            var ruleSetName: String?
            var state: TunnelRequestState
            var endedAt: CFAbsoluteTime?
            var closeReason: TunnelRequestCloseReason?
            var closeDetail: String?
        }

        private let detail: Mutex<Detail>
        private let bytesIn = Atomic<Int64>(0)
        private let bytesOut = Atomic<Int64>(0)

        fileprivate init(
            protocol: TunnelRequestProtocol,
            host: String,
            port: UInt16,
            routeTarget: RouteTarget,
            defaultRouteTarget: RouteTarget,
            ruleSetName: String?,
            process: TunnelRequestProcess?,
            device: RemoteDeviceRegistry.Device?,
            deviceAddress: String?,
            isOpen: Bool,
            closedCount: ClosedCount
        ) {
            let now = CFAbsoluteTimeGetCurrent()
            self.timestamp = now
            self.protocol = `protocol`
            self.port = port
            self.defaultRouteTarget = defaultRouteTarget
            self.device = device
            self.deviceAddress = deviceAddress
            self.closedCount = closedCount
            self.detail = Mutex(
                Detail(
                    process: process,
                    host: host,
                    routeTarget: routeTarget,
                    ruleSetName: ruleSetName,
                    state: isOpen ? .connecting : .closed,
                    endedAt: isOpen ? nil : now
                )
            )
            if !isOpen { closedCount.increment() }
        }

        deinit {
            close()
        }

        package func route(host: String, routeTarget: RouteTarget, ruleSetName: String?) {
            detail.withLock { detail in
                detail.host = host
                detail.routeTarget = routeTarget
                detail.ruleSetName = ruleSetName
            }
        }

        package func establish() {
            detail.withLock { detail in
                guard detail.state == .connecting else { return }
                detail.state = .established
            }
        }

        package func close() {
            let now = CFAbsoluteTimeGetCurrent()
            let didClose = detail.withLock { detail in
                guard detail.state != .closed else { return false }
                detail.state = .closed
                detail.endedAt = now
                return true
            }
            guard didClose else { return }
            closedCount.increment()
            device?.closeConnection()
        }

        package func setCloseReason(_ reason: TunnelRequestCloseReason, detail: String? = nil) {
            self.detail.withLock { state in
                guard state.closeReason == nil else { return }
                state.closeReason = reason
                state.closeDetail = detail
            }
        }

        package func addBytesIn(_ count: Int) {
            bytesIn.wrappingAdd(Int64(count), ordering: .relaxed)
            device?.addBytesIn(count)
        }

        package func addBytesOut(_ count: Int) {
            bytesOut.wrappingAdd(Int64(count), ordering: .relaxed)
            device?.addBytesOut(count)
        }

        fileprivate func setProcess(_ process: TunnelRequestProcess?) {
            detail.withLock { $0.process = process }
        }

        fileprivate var endedAt: CFAbsoluteTime? {
            detail.withLock { $0.endedAt }
        }

        fileprivate var entry: Entry {
            let detail = detail.withLock { $0 }
            return Entry(
                id: id,
                timestamp: timestamp,
                process: detail.process,
                device: deviceAddress,
                protocol: `protocol`,
                host: detail.host,
                port: port,
                routeTarget: detail.routeTarget,
                ruleSetName: detail.ruleSetName,
                defaultRouteTarget: defaultRouteTarget,
                state: detail.state,
                endedAt: detail.endedAt,
                bytesIn: bytesIn.load(ordering: .relaxed),
                bytesOut: bytesOut.load(ordering: .relaxed),
                closeReason: detail.closeReason,
                closeDetail: detail.closeDetail
            )
        }
    }

    fileprivate final class ClosedCount: Sendable {
        private let value = Atomic<Int>(0)

        func increment() {
            value.wrappingAdd(1, ordering: .relaxed)
        }

        func load() -> Int {
            value.load(ordering: .relaxed)
        }

        func store(_ count: Int) {
            value.store(count, ordering: .relaxed)
        }
    }

    private static let compactionThreshold = TunnelConstants.requestLogMaxEntries + max(16, TunnelConstants.requestLogMaxEntries / 4)
    private static let openRecordLimit = TunnelLimits.tcpMaxConnections + TunnelLimits.udpMaxFlows + 128

    private let records = Mutex<[Record]>([])
    private let closedCount = ClosedCount()
    private let defaultRouteTargets = Mutex<(host: RouteTarget, devices: [IPAddress: RouteTarget])>((.direct, [:]))
    private let processResolver: SourceProcessResolver
    private let remoteDevices: RemoteDeviceRegistry

    package init(processResolver: SourceProcessResolver, remoteDevices: RemoteDeviceRegistry) {
        self.processResolver = processResolver
        self.remoteDevices = remoteDevices
    }

    package func setDefaultRouteTargets(host: RouteTarget, devices: [IPAddress: RouteTarget]) {
        defaultRouteTargets.withLock { $0 = (host, devices) }
    }

    // MARK: - Recording

    package func open(
        source: RequestSource,
        protocol: TunnelRequestProtocol,
        host: String,
        port: UInt16,
        routeTarget: RouteTarget,
        ruleSetName: String?
    ) -> Record {
        add(source: source, protocol: `protocol`, host: host, port: port, routeTarget: routeTarget, ruleSetName: ruleSetName, isOpen: true)
    }

    package func record(
        source: RequestSource?,
        protocol: TunnelRequestProtocol,
        host: String,
        port: UInt16,
        routeTarget: RouteTarget,
        ruleSetName: String? = nil
    ) {
        add(source: source, protocol: `protocol`, host: host, port: port, routeTarget: routeTarget, ruleSetName: ruleSetName, isOpen: false)
    }

    @discardableResult
    private func add(
        source: RequestSource?,
        protocol: TunnelRequestProtocol,
        host: String,
        port: UInt16,
        routeTarget: RouteTarget,
        ruleSetName: String?,
        isOpen: Bool
    ) -> Record {
        let isRemote = source?.isRemote ?? false
        let address = isRemote ? source?.origin.source.address : nil
        let record = Record(
            protocol: `protocol`,
            host: host,
            port: port,
            routeTarget: routeTarget,
            defaultRouteTarget: defaultRouteTargets.withLock { targets in
                address.flatMap { targets.devices[$0] } ?? targets.host
            },
            ruleSetName: ruleSetName,
            process: source?.resolvedProcess,
            device: isOpen ? address.flatMap(remoteDevices.openConnection(from:)) : nil,
            deviceAddress: address?.description,
            isOpen: isOpen,
            closedCount: closedCount
        )
        records.withLock { records in
            records.append(record)
            if closedCount.load() > Self.compactionThreshold || records.count > TunnelConstants.requestLogMaxEntries + Self.openRecordLimit {
                compact(&records)
            }
        }
        if let source, !isRemote, case .unresolved = source.process, SourceProcessResolver.isSupported {
            Task { [processResolver] in
                record.setProcess(await processResolver.process(for: source.origin))
            }
        }
        return record
    }

    // MARK: - Reading

    package func snapshot() -> [Entry] {
        records.withLock { records in
            compact(&records)
            return records
        }.map(\.entry)
    }

    // MARK: - Retention

    private func compact(_ records: inout [Record]) {
        var closed = records.count { $0.endedAt != nil }
        var excess = closed - TunnelConstants.requestLogMaxEntries
        if excess > 0 {
            closed -= excess
            records.removeAll { record in
                guard excess > 0, record.endedAt != nil else { return false }
                excess -= 1
                return true
            }
        }
        let overflow = records.count - closed - Self.openRecordLimit
        if overflow > 0 {
            var remaining = overflow
            records.removeAll { record in
                guard remaining > 0, record.endedAt == nil else { return false }
                remaining -= 1
                return true
            }
        }
        closedCount.store(closed)
    }
}
