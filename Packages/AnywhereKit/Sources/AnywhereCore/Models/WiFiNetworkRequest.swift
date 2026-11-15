//
//  WiFiNetworkRequest.swift
//  Anywhere
//
//  Created by NodePassProject on 11/13/26.
//

#if os(macOS)
import Foundation

package nonisolated enum WiFiNetworkRequest {
    private final class Subscription: Sendable {
        let continuation: AsyncStream<Void>.Continuation

        init(continuation: AsyncStream<Void>.Continuation) {
            self.continuation = continuation
        }
    }

    private static let name = "\(AWCore.Identifier.bundle).wifiNetworkRequested"

    package static func post() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(name as CFString),
            nil,
            nil,
            true
        )
    }

    package static func observe() -> AsyncStream<Void> {
        AsyncStream(Void.self, bufferingPolicy: .bufferingNewest(1)) { continuation in
            let subscription = Subscription(continuation: continuation)
            let context = BridgeContext.passRetained(subscription)

            let callback: CFNotificationCallback = { _, observer, _, _, _ in
                guard let observer else { return }
                BridgeContext.unretained(observer, as: Subscription.self).continuation.yield()
            }
            CFNotificationCenterAddObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                context,
                callback,
                name as CFString,
                nil,
                .deliverImmediately
            )

            continuation.onTermination = { [subscription] _ in
                CFNotificationCenterRemoveEveryObserver(
                    CFNotificationCenterGetDarwinNotifyCenter(),
                    BridgeContext.passUnretained(subscription)
                )
                BridgeContext.release(subscription)
            }
        }
    }
}
#endif
