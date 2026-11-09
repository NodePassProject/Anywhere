//
//  BridgeContext.swift
//  Anywhere
//
//  Created by NodePassProject on 7/15/26.
//

import Foundation

package nonisolated enum BridgeContext {
    package static func passRetained<T: AnyObject>(_ object: T) -> UnsafeMutableRawPointer {
        Unmanaged.passRetained(object).toOpaque()
    }
    
    package static func passUnretained<T: AnyObject>(_ object: T) -> UnsafeMutableRawPointer {
        Unmanaged.passUnretained(object).toOpaque()
    }
    
    package static func unretained<T: AnyObject>(
        _ pointer: UnsafeMutableRawPointer,
        as _: T.Type = T.self
    ) -> T {
        Unmanaged<T>.fromOpaque(pointer).takeUnretainedValue()
    }
    
    package static func consume<T: AnyObject>(
        _ pointer: UnsafeMutableRawPointer,
        as _: T.Type = T.self
    ) -> T {
        Unmanaged<T>.fromOpaque(pointer).takeRetainedValue()
    }
    
    package static func release<T: AnyObject>(_ object: T) {
        Unmanaged.passUnretained(object).release()
    }
}
