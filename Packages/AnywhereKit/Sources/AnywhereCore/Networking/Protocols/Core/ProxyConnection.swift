//
//  ProxyConnection.swift
//  Anywhere
//
//  Created by NodePassProject on 1/26/26.
//

import Foundation

package nonisolated protocol ProxyConnection: AnyObject, Sendable {
    nonisolated var outerTLSVersion: TLSVersion? { get }
    nonisolated var deliversDatagrams: Bool { get }
    nonisolated var isConnected: Bool { get }
    
    func send(_ data: Data) async throws
    func receive() async throws -> Data?
    
    func sendRaw(_ data: Data) async throws
    func receiveRaw() async throws -> Data?
    func sendDirectRaw(_ data: Data) async throws
    func receiveDirectRaw() async throws -> Data?
    
    nonisolated func cancel()
    nonisolated func abort()
}

// MARK: - Defaults

nonisolated extension ProxyConnection {
    package var outerTLSVersion: TLSVersion? { nil }

    package var deliversDatagrams: Bool { false }
    
    package func send(_ data: Data) async throws {
        try await sendRaw(data)
    }

    package func receive() async throws -> Data? {
        try await receiveRaw()
    }

    package func sendDirectRaw(_ data: Data) async throws {
        try await sendRaw(data)
    }

    package func receiveDirectRaw() async throws -> Data? {
        try await receiveRaw()
    }

    package func abort() {
        cancel()
    }
}
