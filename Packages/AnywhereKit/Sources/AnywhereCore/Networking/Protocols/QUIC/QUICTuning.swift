//
//  QUICTuning.swift
//  Anywhere
//
//  Created by NodePassProject on 4/13/26.
//

import Foundation
import AnywhereQUIC

package nonisolated struct QUICTuning {

    // MARK: Congestion control

    package enum CongestionControl {
        case reno
        case cubic
        case bbr
        case brutal(initialBps: UInt64)
    }

    package var cc: CongestionControl

    package func makeCongestionController() -> any QUICCongestionController {
        switch cc {
        case .reno: QUICNewRenoCongestionController()
        case .cubic: QUICCubicCongestionController()
        case .bbr: QUICBBRCongestionController()
        case .brutal(let initialBps): QUICBrutalCongestionController(bytesPerSecond: initialBps)
        }
    }

    // MARK: Flow-control windows
    
    package var maxStreamWindow: UInt64
    package var maxWindow: UInt64

    // MARK: Initial transport parameters

    package var initialMaxData: UInt64
    package var initialMaxStreamDataBidiLocal: UInt64
    package var initialMaxStreamDataBidiRemote: UInt64
    package var initialMaxStreamDataUni: UInt64
    package var initialMaxStreamsBidi: UInt64
    package var initialMaxStreamsUni: UInt64

    // MARK: Timeouts (nanoseconds)

    package var maxIdleTimeout: UInt64
    package var handshakeTimeout: UInt64
    package var keepAliveTimeout: UInt64

    // MARK: Acknowledgements

    package var ackThreshold: Int

    // MARK: Misc
    
    package var disableActiveMigration: Bool
}

nonisolated extension QUICTuning {
    package static let http3 = QUICTuning(
        cc: .cubic,
        maxStreamWindow: 64 * 1024 * 1024,
        maxWindow: 128 * 1024 * 1024,
        initialMaxData: 64 * 1024 * 1024,
        initialMaxStreamDataBidiLocal: 16 * 1024 * 1024,
        initialMaxStreamDataBidiRemote: 16 * 1024 * 1024,
        initialMaxStreamDataUni: 16 * 1024 * 1024,
        initialMaxStreamsBidi: 1024,
        initialMaxStreamsUni: 100,
        maxIdleTimeout: 30 * 1_000_000_000,
        handshakeTimeout: 10 * 1_000_000_000,
        keepAliveTimeout: 15 * 1_000_000_000,
        ackThreshold: 2,
        disableActiveMigration: false
    )

    package static let xhttp: QUICTuning = {
        var tuning = QUICTuning.http3
        tuning.cc = .bbr
        return tuning
    }()
    
    package static func hysteria(congestionControl: HysteriaCongestionControl, uploadMbps: Int) -> QUICTuning {
        switch congestionControl {
        case .brutal:
            let bps = UInt64(max(0, uploadMbps)) * 1_000_000 / 8
            return QUICTuning(
                cc: .brutal(initialBps: bps),
                maxStreamWindow: 2 * 1024 * 1024,
                maxWindow: 4 * 1024 * 1024,
                initialMaxData: 4 * 1024 * 1024,
                initialMaxStreamDataBidiLocal: 2 * 1024 * 1024,
                initialMaxStreamDataBidiRemote: 2 * 1024 * 1024,
                initialMaxStreamDataUni: 2 * 1024 * 1024,
                initialMaxStreamsBidi: 1024,
                initialMaxStreamsUni: 16,
                maxIdleTimeout: 30 * 1_000_000_000,
                handshakeTimeout: 10 * 1_000_000_000,
                keepAliveTimeout: 10 * 1_000_000_000,
                ackThreshold: 10,
                disableActiveMigration: false
            )
        case .bbr:
            return QUICTuning(
                cc: .bbr,
                maxStreamWindow: 16 * 1024 * 1024,
                maxWindow: 32 * 1024 * 1024,
                initialMaxData: 8 * 1024 * 1024,
                initialMaxStreamDataBidiLocal: 2 * 1024 * 1024,
                initialMaxStreamDataBidiRemote: 2 * 1024 * 1024,
                initialMaxStreamDataUni: 2 * 1024 * 1024,
                initialMaxStreamsBidi: 1024,
                initialMaxStreamsUni: 16,
                maxIdleTimeout: 30 * 1_000_000_000,
                handshakeTimeout: 10 * 1_000_000_000,
                keepAliveTimeout: 10 * 1_000_000_000,
                ackThreshold: 10,
                disableActiveMigration: false
            )
        }
    }
    
    #if os(macOS)
    private static let nowhereMaxStreamWindow: UInt64 = 64 * 1024 * 1024
    private static let nowhereMaxWindow: UInt64 = 512 * 1024 * 1024
    #else
    private static let nowhereMaxStreamWindow: UInt64 = 16 * 1024 * 1024
    private static let nowhereMaxWindow: UInt64 = 32 * 1024 * 1024
    #endif

    package static let nowhere = QUICTuning(
        cc: .bbr,
        maxStreamWindow: nowhereMaxStreamWindow,
        maxWindow: nowhereMaxWindow,
        initialMaxData: nowhereMaxWindow,
        initialMaxStreamDataBidiLocal: 512 * 1024,
        initialMaxStreamDataBidiRemote: 0,
        initialMaxStreamDataUni: 0,
        initialMaxStreamsBidi: 0,
        initialMaxStreamsUni: 0,
        maxIdleTimeout: 30 * 1_000_000_000,
        handshakeTimeout: 10 * 1_000_000_000,
        keepAliveTimeout: 10 * 1_000_000_000,
        ackThreshold: 10,
        disableActiveMigration: false
    )
}
