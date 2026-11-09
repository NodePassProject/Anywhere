//
//  TLS13HandshakeState.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation

package nonisolated struct TLS13HandshakeState {
    package var keyDerivation: TLS13KeyDerivation?
    package var handshakeSecret: Data?
    package var handshakeKeys: TLS13HandshakeKeys?
    package var applicationKeys: TLS13ApplicationKeys?
    package var handshakeTranscript: Data?
    package var serverHandshakeSeqNum: UInt64 = 0
    package var transcriptBeforeCertVerify: Data?
    package var certificateVerifySignature: Data?
    package var certificateVerifyAlgorithm: UInt16 = 0
    package var clientCertRequested = false
}
