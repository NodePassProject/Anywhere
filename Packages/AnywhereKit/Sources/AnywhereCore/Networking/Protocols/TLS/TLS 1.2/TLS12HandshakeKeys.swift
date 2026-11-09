//
//  TLS12HandshakeKeys.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation

package nonisolated struct TLS12HandshakeKeys {
    package let clientMACKey: Data
    package let serverMACKey: Data
    package let clientKey: Data
    package let serverKey: Data
    package let clientIV: Data
    package let serverIV: Data
}
