//
//  TLSNamedGroup.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

package nonisolated enum TLSNamedGroup {
    package static let secp256: UInt16 = 0x0017
    package static let secp384: UInt16 = 0x0018
    package static let x25519: UInt16 = 0x001D
    package static let x25519MLKEM768: UInt16 = 0x11EC
}
