//
//  MLKEM768+seeded.swift
//  Anywhere
//
//  Created by NodePassProject on 11/23/26.
//

import CryptoKit
import Foundation

@available(iOS 26.0, macOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
nonisolated extension MLKEM768.PrivateKey {
    private static let seedSize = SymmetricKeySize(bitCount: 512)

    package static func seeded() throws -> MLKEM768.PrivateKey {
        try SymmetricKey(size: seedSize).withUnsafeBytes { seed in
            try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil)
        }
    }
}
