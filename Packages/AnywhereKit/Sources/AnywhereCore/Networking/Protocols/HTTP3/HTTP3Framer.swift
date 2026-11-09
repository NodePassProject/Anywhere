//
//  HTTP3Framer.swift
//  Anywhere
//
//  Created by NodePassProject on 4/11/26.
//

import Foundation

// MARK: - Frame Types

package nonisolated enum HTTP3FrameType: UInt64 {
    case data           = 0x00
    case headers        = 0x01
    case cancelPush     = 0x03
    case settings       = 0x04
    case pushPromise    = 0x05
    case goaway         = 0x07
    case maxPushId      = 0x0D
}

// MARK: - Settings IDs

package nonisolated enum HTTP3SettingsID: UInt64 {
    case qpackMaxTableCapacity  = 0x01
    case maxFieldSectionSize    = 0x06
    case qpackBlockedStreams    = 0x07
    /// RFC 9220 — enables extended CONNECT with the `:protocol` pseudo-header.
    case enableConnectProtocol  = 0x08
    /// RFC 9297 — HTTP Datagrams for CONNECT-UDP and friends.
    case h3Datagram             = 0x33
}

// MARK: - Error Codes (RFC 9114 §8.1)

/// Application error codes carried on QUIC CONNECTION_CLOSE / RESET_STREAM / STOP_SENDING.
package nonisolated enum HTTP3ErrorCode: UInt64 {
    case noError                = 0x0100
    case generalProtocolError   = 0x0101
    case internalError          = 0x0102
    case streamCreationError    = 0x0103
    case closedCriticalStream   = 0x0104
    case frameUnexpected        = 0x0105
    case frameError             = 0x0106
    case excessiveLoad          = 0x0107
    case idError                = 0x0108
    case settingsError          = 0x0109
    case missingSettings        = 0x010A
    case requestRejected        = 0x010B
    case requestCancelled       = 0x010C
    case requestIncomplete      = 0x010D
    case messageError           = 0x010E
    case connectError           = 0x010F
    case versionFallback        = 0x0110
}

// MARK: - HTTP3Framer

package nonisolated enum HTTP3Framer {

    // MARK: - Frame Construction

    package static func headersFrame(headerBlock: Data) -> Data {
        var frame = Data()
        frame.append(contentsOf: QUICVarInt.encode(HTTP3FrameType.headers.rawValue))
        frame.append(contentsOf: QUICVarInt.encode(UInt64(headerBlock.count)))
        frame.append(headerBlock)
        return frame
    }

    package static func dataFrame(payload: Data) -> Data {
        var frame = Data()
        frame.append(contentsOf: QUICVarInt.encode(HTTP3FrameType.data.rawValue))
        frame.append(contentsOf: QUICVarInt.encode(UInt64(payload.count)))
        frame.append(payload)
        return frame
    }

    package static func clientSettingsFrame() -> Data {
        var payload = Data()

        payload.append(contentsOf: QUICVarInt.encode(HTTP3SettingsID.qpackMaxTableCapacity.rawValue))
        payload.append(contentsOf: QUICVarInt.encode(0))

        payload.append(contentsOf: QUICVarInt.encode(HTTP3SettingsID.qpackBlockedStreams.rawValue))
        payload.append(contentsOf: QUICVarInt.encode(0))

        payload.append(contentsOf: QUICVarInt.encode(HTTP3SettingsID.maxFieldSectionSize.rawValue))
        payload.append(contentsOf: QUICVarInt.encode(262144))

        payload.append(contentsOf: QUICVarInt.encode(HTTP3SettingsID.enableConnectProtocol.rawValue))
        payload.append(contentsOf: QUICVarInt.encode(1))

        payload.append(contentsOf: QUICVarInt.encode(HTTP3SettingsID.h3Datagram.rawValue))
        payload.append(contentsOf: QUICVarInt.encode(1))

        var frame = Data()
        frame.append(contentsOf: QUICVarInt.encode(HTTP3FrameType.settings.rawValue))
        frame.append(contentsOf: QUICVarInt.encode(UInt64(payload.count)))
        frame.append(payload)
        return frame
    }

    // MARK: - Frame Parsing

    package struct Frame {
        package let type: UInt64
        package let payload: Data
    }

    /// Returns (Frame, bytesConsumed) or nil. `payload` is a zero-copy slice with
    /// non-zero startIndex; downstream parsers must index relative to startIndex.
    package static func parseFrame(from data: Data, offset: Int = 0) -> (Frame, Int)? {
        var position = offset

        guard let (frameType, typeLen) = QUICVarInt.decode(from: data, offset: position) else { return nil }
        position += typeLen

        guard let (payloadLen, lenBytes) = QUICVarInt.decode(from: data, offset: position) else { return nil }
        position += lenBytes

        let totalLen = position - offset + Int(payloadLen)
        guard offset + totalLen <= data.count else { return nil }

        let base = data.startIndex
        let payload = data[(base + position)..<(base + position + Int(payloadLen))]
        return (Frame(type: frameType, payload: payload), totalLen)
    }
}
