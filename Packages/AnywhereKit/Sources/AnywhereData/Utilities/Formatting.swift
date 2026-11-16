//
//  Formatting.swift
//  Anywhere
//
//  Created by NodePassProject on 9/23/26.
//

import Foundation
import AnywhereCore

package nonisolated enum Formatting {
    private static let byteCountStyle = ByteCountFormatStyle(style: .binary, spellsOutZero: false)

    package static func formatBytes(_ bytes: Int64) -> String {
        bytes.formatted(byteCountStyle)
    }

    package static func formatBytesPerSecond(_ bytesPerSecond: Int64?) -> String {
        guard let bytesPerSecond else { return "—" }
        return String(localized: "\(formatBytes(bytesPerSecond))/s", bundle: .module)
    }

    package static func formatMilliseconds(_ ms: Int?) -> String {
        guard let ms else { return "—" }
        return String(localized: "\(ms) ms", bundle: .module)
    }

    package static func formatDuration(_ seconds: TimeInterval) -> String {
        Duration.seconds(seconds).formatted(
            .units(allowed: [.hours, .minutes, .seconds], width: .narrow, maximumUnitCount: 2)
        )
    }
}
