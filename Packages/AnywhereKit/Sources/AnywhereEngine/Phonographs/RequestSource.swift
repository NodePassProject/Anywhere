//
//  RequestSource.swift
//  Anywhere
//
//  Created by NodePassProject on 11/15/26.
//

import AnywhereIP
import AnywhereCore

package nonisolated struct RequestOrigin: Hashable, Sendable {
    package enum Transport: Hashable, Sendable {
        case tcp
        case udp
    }

    package let transport: Transport
    package let source: IPEndpoint
    package let destination: IPEndpoint

    package init(transport: Transport, source: IPEndpoint, destination: IPEndpoint) {
        self.transport = transport
        self.source = source
        self.destination = destination
    }
}

package nonisolated struct RequestSource: Sendable {
    package enum Process: Sendable {
        case unresolved
        case resolved(TunnelRequestProcess?)
    }

    package let origin: RequestOrigin
    package var process: Process

    package init(origin: RequestOrigin, process: Process = .unresolved) {
        self.origin = origin
        self.process = process
    }

    package var resolvedProcess: TunnelRequestProcess? {
        if case .resolved(let process) = process { return process }
        return nil
    }
}
