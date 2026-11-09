//
//  TLS13ApplicationKeys.swift
//  Anywhere
//
//  Created by NodePassProject on 6/19/26.
//

import Foundation

package nonisolated struct TLS13ApplicationKeys {
    package let clientKey: Data
    package let clientIV: Data
    package let serverKey: Data
    package let serverIV: Data
    package let clientTrafficSecret: Data
    package let serverTrafficSecret: Data
}
