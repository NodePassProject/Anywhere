//
//  AVFoundationConcurrencyBridge.swift
//  Anywhere
//
//  Created by NodePassProject on 7/18/26.
//

import AVFoundation
import AnywhereCore
import AnywhereData

extension AVCaptureSession: @unchecked @retroactive Sendable { }
