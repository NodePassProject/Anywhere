//
//  ChangeChannel.swift
//  Anywhere
//
//  Created by NodePassProject on 11/9/26.
//

import Foundation
import Synchronization

/// Carries `AWCore.Change` from the code that writes settings to the code that reacts.
package protocol ChangeChannel: Sendable {
    func publish(_ change: AWCore.Change)
    func subscribe(to changes: Set<AWCore.Change>) -> AsyncStream<AWCore.Change>
}

extension ChangeChannel where Self == DarwinNotificationChannel {
    package static var darwinNotifications: Self { DarwinNotificationChannel() }
}

extension ChangeChannel where Self == InProcessChangeChannel {
    package static var inProcess: Self { InProcessChangeChannel() }
}

// MARK: - Darwin Notifications

/// Reaches every process on the device, for processes that share one store.
package struct DarwinNotificationChannel: ChangeChannel {
    private final class Subscription: Sendable {
        let changes: [String: AWCore.Change]
        let continuation: AsyncStream<AWCore.Change>.Continuation

        init(changes: [String: AWCore.Change], continuation: AsyncStream<AWCore.Change>.Continuation) {
            self.changes = changes
            self.continuation = continuation
        }
    }

    package init() {}

    package func publish(_ change: AWCore.Change) {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(Self.name(for: change)),
            nil,
            nil,
            true
        )
    }

    package func subscribe(to changes: Set<AWCore.Change>) -> AsyncStream<AWCore.Change> {
        AsyncStream(AWCore.Change.self, bufferingPolicy: .unbounded) { continuation in
            let subscription = Subscription(
                changes: Dictionary(uniqueKeysWithValues: changes.map { (Self.name(for: $0) as String, $0) }),
                continuation: continuation
            )
            let context = BridgeContext.passRetained(subscription)
            let center = CFNotificationCenterGetDarwinNotifyCenter()

            let callback: CFNotificationCallback = { _, observer, name, _, _ in
                guard let observer, let name else { return }
                let subscription = BridgeContext.unretained(observer, as: Subscription.self)
                if let change = subscription.changes[name.rawValue as String] {
                    subscription.continuation.yield(change)
                }
            }

            for name in subscription.changes.keys {
                CFNotificationCenterAddObserver(center, context, callback, name as CFString, nil, .deliverImmediately)
            }

            continuation.onTermination = { [subscription] _ in
                CFNotificationCenterRemoveEveryObserver(
                    CFNotificationCenterGetDarwinNotifyCenter(),
                    BridgeContext.passUnretained(subscription)
                )
                BridgeContext.release(subscription)
            }
        }
    }

    private static func name(for change: AWCore.Change) -> CFString {
        "\(AWCore.Identifier.bundle).\(change.rawValue)Changed" as CFString
    }
}

// MARK: - In-Process

/// Stays inside this process, for processes whose store nobody else can read.
package final class InProcessChangeChannel: ChangeChannel {
    private struct Subscriber: Sendable {
        let changes: Set<AWCore.Change>
        let continuation: AsyncStream<AWCore.Change>.Continuation
    }

    private let subscribers = Mutex<[UUID: Subscriber]>([:])

    package init() {}

    package func publish(_ change: AWCore.Change) {
        let continuations = subscribers.withLock { subscribers in
            subscribers.values.filter { $0.changes.contains(change) }.map(\.continuation)
        }
        for continuation in continuations {
            continuation.yield(change)
        }
    }

    package func subscribe(to changes: Set<AWCore.Change>) -> AsyncStream<AWCore.Change> {
        AsyncStream(AWCore.Change.self, bufferingPolicy: .unbounded) { continuation in
            let id = UUID()
            subscribers.withLock { $0[id] = Subscriber(changes: changes, continuation: continuation) }
            continuation.onTermination = { [weak self] _ in
                self?.subscribers.withLock { _ = $0.removeValue(forKey: id) }
            }
        }
    }
}
