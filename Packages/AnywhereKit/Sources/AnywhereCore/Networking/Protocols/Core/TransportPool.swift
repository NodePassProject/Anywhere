//
//  TransportPool.swift
//  Anywhere
//
//  Created by NodePassProject on 7/13/26.
//

package nonisolated protocol TransportPool: AnyObject, Sendable {
    func reclaim()
}
