//
//  MITMCertificateStorage.swift
//  Anywhere
//
//  Created by NodePassProject on 11/14/26.
//

import Foundation
import Security

package protocol MITMCertificateStorage: Sendable {
    func generatePrivateKey() throws -> SecKey
    func writePrivateKey(_ key: SecKey) throws
    func readPrivateKey() throws -> SecKey
    func deletePrivateKey()
    func writeCertificate(_ data: Data) throws
    func readCertificate() throws -> Data
    func deleteCertificate()
    var isTrusted: Bool? { get }
}
