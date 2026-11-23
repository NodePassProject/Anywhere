//
//  SocketReadinessBridge.swift
//  Anywhere
//
//  Created by NodePassProject on 11/21/26.
//

import Foundation
import Synchronization

package nonisolated final class SocketReadinessBridge: @unchecked Sendable {
    private enum Interest {
        case inactive
        case suspended
        case armed
    }

    private struct State {
        var read = Interest.inactive
        var write = Interest.inactive
        var closed = false
    }

    private final class Descriptor: @unchecked Sendable {
        private let value: Int32
        private var openSources = 2

        init(_ value: Int32) {
            self.value = value
        }

        func sourceCancelled() {
            openSources -= 1
            if openSources == 0 { Darwin.close(value) }
        }
    }

    package let descriptor: Int32

    private let readSource: DispatchSourceRead
    private let writeSource: DispatchSourceWrite
    private let pathEnrollment: PathLedger.Enrollment
    private let state = Mutex(State())

    package init(
        descriptor: Int32,
        queue: DispatchQueue,
        onReadable: @escaping @Sendable () -> Void,
        onWritable: @escaping @Sendable () -> Void,
        onPathLost: @escaping @Sendable () -> Void
    ) {
        self.descriptor = descriptor
        let owner = Descriptor(descriptor)
        readSource = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        readSource.setEventHandler(handler: onReadable)
        readSource.setCancelHandler { owner.sourceCancelled() }
        writeSource = DispatchSource.makeWriteSource(fileDescriptor: descriptor, queue: queue)
        writeSource.setEventHandler(handler: onWritable)
        writeSource.setCancelHandler { owner.sourceCancelled() }
        pathEnrollment = PathLedger.shared.enroll(descriptor: descriptor, queue: queue, onPathLost: onPathLost)
    }

    deinit {
        close()
    }

    package func setReadInterest(_ enabled: Bool) {
        state.withLock { state in
            guard !state.closed else { return }
            Self.apply(enabled, to: &state.read, source: readSource)
        }
    }

    package func setWriteInterest(_ enabled: Bool) {
        state.withLock { state in
            guard !state.closed else { return }
            Self.apply(enabled, to: &state.write, source: writeSource)
        }
    }

    package func close() {
        state.withLock { state in
            guard !state.closed else { return }
            state.closed = true
            PathLedger.shared.withdraw(pathEnrollment)
            Self.apply(true, to: &state.read, source: readSource)
            Self.apply(true, to: &state.write, source: writeSource)
            readSource.cancel()
            writeSource.cancel()
        }
    }

    private static func apply(_ enabled: Bool, to interest: inout Interest, source: any DispatchSourceProtocol) {
        switch (interest, enabled) {
        case (.inactive, true):
            source.activate()
            interest = .armed
        case (.suspended, true):
            source.resume()
            interest = .armed
        case (.armed, false):
            source.suspend()
            interest = .suspended
        case (.inactive, false), (.suspended, false), (.armed, true):
            break
        }
    }
}
