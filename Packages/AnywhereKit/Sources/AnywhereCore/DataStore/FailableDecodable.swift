//
//  FailableDecodable.swift
//  Anywhere
//
//  Created by NodePassProject on 5/9/26.
//

import Foundation

package nonisolated struct FailableDecodable<T: Decodable>: Decodable {
    package let value: T?
    package init(from decoder: Decoder) throws {
        value = try? T(from: decoder)
    }
}

nonisolated extension JSONDecoder {
    package func decodeSkippingInvalid<T: Decodable>(
        _ type: [T].Type,
        from data: Data
    ) -> [T]? {
        guard let wrapped = try? decode([FailableDecodable<T>].self, from: data) else {
            return nil
        }
        return wrapped.compactMap(\.value)
    }
}

nonisolated extension KeyedDecodingContainer {
    package func decodeSkippingInvalid<T: Decodable>(
        _ type: [T].Type,
        forKey key: Key
    ) throws -> [T] {
        let wrapped = try decode([FailableDecodable<T>].self, forKey: key)
        return wrapped.compactMap(\.value)
    }
}
