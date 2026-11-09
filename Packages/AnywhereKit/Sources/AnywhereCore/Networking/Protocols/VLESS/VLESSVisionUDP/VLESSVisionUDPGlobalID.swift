//
//  VLESSVisionUDPGlobalID.swift
//  Anywhere
//
//  Created by NodePassProject on 3/1/26.
//

import Foundation
import Security
import BLAKE

package nonisolated enum VLESSVisionUDPGlobalID {
    private static let baseKey: [UInt8] = {
        var key = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &key)
        return key
    }()

    package static func generateGlobalID(sourceAddress: String) -> Data {
        var hasher = BLAKE3(key: baseKey)
        hasher.update(data: Array(sourceAddress.utf8))
        return Data(hasher.finalize(outputByteCount: 8))
    }
}
