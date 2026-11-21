//
//  UDPSourcePortTable.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation
import Synchronization
import AnywhereIP
import AnywhereCore

package nonisolated final class UDPSourcePortTable: Sendable {
    package final class Lease: Sendable {
        package let port: UDPSourcePort
        private let source: IPEndpoint
        private let table: UDPSourcePortTable
        private let released = Atomic<Bool>(false)

        fileprivate init(port: UDPSourcePort, source: IPEndpoint, table: UDPSourcePortTable) {
            self.port = port
            self.source = source
            self.table = table
        }

        deinit {
            release()
        }

        package func release() {
            guard released.compareExchange(expected: false, desired: true, ordering: .relaxed).exchanged else { return }
            table.release(source)
        }
    }

    private struct Entry {
        let port: UDPSourcePort
        var leases: Int
    }

    private let entries = Mutex([IPEndpoint: Entry]())

    package init() {}

    package func lease(for source: IPEndpoint) -> Lease {
        let port = entries.withLock { entries in
            var entry = entries[source] ?? Entry(port: UDPSourcePort(), leases: 0)
            entry.leases += 1
            entries[source] = entry
            return entry.port
        }
        return Lease(port: port, source: source, table: self)
    }

    private func release(_ source: IPEndpoint) {
        entries.withLock { entries in
            guard var entry = entries[source] else { return }
            entry.leases -= 1
            entries[source] = entry.leases > 0 ? entry : nil
        }
    }
}
