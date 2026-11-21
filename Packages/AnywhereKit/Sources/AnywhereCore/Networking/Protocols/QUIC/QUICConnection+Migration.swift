//
//  QUICConnection+Migration.swift
//  Anywhere
//
//  Created by NodePassProject on 7/18/26.
//

import Foundation
import Synchronization
import AnywhereQUIC

nonisolated private let logger = AnywhereLogger(category: "QUICConnection")

extension QUICConnectionCore {

    package enum PathValidationResult {
        case success, failure, aborted
    }

    // MARK: Migration

    package var migrationEnabled: Bool {
        transport == nil && !tuning.disableActiveMigration
    }

    package func makeMigrationLocalAddr() -> sockaddr_storage {
        migrationCounter = migrationCounter &+ 1
        let tag = migrationCounter == 0 ? 1 : migrationCounter
        var storage = sockaddr_storage()
        withUnsafeMutablePointer(to: &storage) { sp in
            if Int32(remoteAddr.ss_family) == AF_INET6 {
                sp.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    sin6.pointee = sockaddr_in6()
                    sin6.pointee.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                    sin6.pointee.sin6_family = sa_family_t(AF_INET6)
                    var a = in6addr_any
                    withUnsafeMutableBytes(of: &a) { bytes in
                        bytes[0] = 0xfd          // unique-local prefix
                        bytes[15] = tag
                    }
                    sin6.pointee.sin6_addr = a
                }
            } else {
                sp.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    sin.pointee = sockaddr_in()
                    sin.pointee.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    sin.pointee.sin_family = sa_family_t(AF_INET)
                    sin.pointee.sin_addr.s_addr = UInt32(tag).bigEndian  // 0.0.0.tag
                }
            }
        }
        return storage
    }

    package func setMigration(_ new: Migration) {
        guard Migration.canTransition(from: migration, to: new) else {
            logger.error(.quic, "Invalid migration transition: \(migration.label) → \(new.label)", subject: host)
            return
        }
        migration = new
    }

    package func attemptReactiveMigration() {
        guard migrationEnabled, phase == .connected, case .none = migration,
              migrationFailures < Self.maxMigrationFailures,
              let engine else {
            close(error: AnywhereError.quic(.connectionFailed(detail: "network path lost")))
            return
        }

        let newCarrier = QUICDatagramCarrier(obfuscator: obfuscator, executor: executor)
        var placeholder = sockaddr_storage()
        let remote = remoteAddr
        do {
            try newCarrier.connect(remoteAddr: remote, localAddr: &placeholder)
        } catch {
            close(error: error)
            return
        }

        let newLocal = makeMigrationLocalAddr()
        do {
            try engine.migrate(to: quicPath(local: newLocal), immediately: true, now: currentTimestamp())
        } catch {
            newCarrier.close()
            migrationFailures += 1
            close(error: AnywhereError.quic(.connectionFailed(detail: "migration rejected: \(AnywhereError.describe(error))")))
            return
        }

        setMigration(.reactiveValidating(localAddr: newLocal))
        let oldCarrier = carrier
        carrier = newCarrier
        localAddr = newLocal
        armActiveCarrier(newCarrier, localAddr: newLocal)
        oldCarrier?.close()
        writeToUDP()
        rescheduleTimer()
    }

    package func handlePathValidation(result: PathValidationResult, pathLocal: QUICSocketAddress) {
        switch migration {
        case .none:
            return
        case .reactiveValidating(let migratingLocal):
            guard pathBelongsToMigration(pathLocal, expected: migratingLocal) else { return }
            switch result {
            case .success:
                setMigration(.none)
                migrationFailures = 0
            case .failure:
                setMigration(.none)
                close(error: AnywhereError.quic(.connectionFailed(detail: "migration path validation failed")))
            case .aborted:
                setMigration(.none)
            }
        }
    }

    private func pathBelongsToMigration(_ pathLocal: QUICSocketAddress, expected: sockaddr_storage) -> Bool {
        pathLocal == QUICSocketAddress(expected, length: addrLen)
    }

    package func sendDatagrams(_ datagrams: [Data], to carrier: QUICDatagramCarrier?) {
        if let transport {
            let datagrams = datagrams.map { datagram in
                datagram.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
            }
            if let transportSealContinuation {
                for datagram in datagrams { transportSealContinuation.yield(datagram) }
            } else {
                publish { for datagram in datagrams { transport.sendDatagram(datagram) } }
            }
            return
        }
        guard let carrier else { return }
        publish { carrier.send(datagrams) }
    }
}
