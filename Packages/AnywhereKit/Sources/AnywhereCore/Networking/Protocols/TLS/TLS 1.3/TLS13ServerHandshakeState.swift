//
//  TLS13ServerHandshakeState.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation

package nonisolated struct TLS13ServerHandshakeState {
    package var keyDerivation: TLS13KeyDerivation?
    package var handshakeSecret: Data?
    package var handshakeKeys: TLS13HandshakeKeys?
    package var applicationKeys: TLS13ApplicationKeys?
    /// Running transcript: ClientHello || (HRR || ClientHello2) || ServerHello || ...
    package var transcript: Data = Data()
    package var clientHandshakeSeqNum: UInt64 = 0
    package var serverHandshakeSeqNum: UInt64 = 0
}
