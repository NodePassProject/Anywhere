//
//  TLS12ServerHandshakeState.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation

package nonisolated struct TLS12ServerHandshakeState {
    package enum Flight: PhaseTransitionable {
        case awaitingClientKeyExchange
        case awaitingChangeCipherSpec
        case awaitingFinished

        package static func canTransition(from old: Flight, to new: Flight) -> Bool {
            switch (old, new) {
            case (.awaitingClientKeyExchange, .awaitingChangeCipherSpec),
                 (.awaitingChangeCipherSpec, .awaitingFinished):
                return true
            default:
                return false
            }
        }
    }
    package var flight: Flight = .awaitingClientKeyExchange

    package var ccsBudget = 4

    package var transcript: Data = Data()
    package var masterSecret: Data?
    package var keys: TLS12HandshakeKeys?
    package var clientRandom: Data?
    package var serverRandom: Data?
    package var extendedMasterSecret: Bool = false
}
