import Foundation
import PrivilegedIPC
import VPNCore

/// The single request-decode result at the helper's transport boundary.
///
/// Move-only because `engineStart` carries the session cookie, certificate
/// passphrase and PKCS#12 as secrets. Every other case is secret-free by
/// construction: a secret path's value never enters a ``JSONValue``.
public enum RequestFrameDecodeResult: ~Copyable, Sendable {
    /// Not a usable wire-v1 envelope; reply with nil `Data` and this code.
    case transportError(PrivilegedIPCTransportErrorCode)
    /// Any operation except `engine.start`, with no secret path present.
    case generic(DecodedRequestFrame)
    /// A fully decoded and validated `engine.start`.
    case engineStart(EngineStartFrame)
    /// A well-formed header whose semantic answer was decided during decode.
    /// Every secret the frame carried has already been wiped.
    case refused(RefusedRequestFrame)
}

/// A decoded `engine.start` frame.
public struct EngineStartFrame: ~Copyable, Sendable {
    public let requestID: RequestID
    public let protocolVersion: UInt16
    private let request: EngineStartRequest

    init(requestID: RequestID, protocolVersion: UInt16, request: consuming EngineStartRequest) {
        self.requestID = requestID
        self.protocolVersion = protocolVersion
        self.request = request
    }

    public consuming func takeRequest() -> EngineStartRequest {
        request
    }
}

/// A frame refused during decode, with the header needed to answer it.
public struct RefusedRequestFrame: Sendable {
    public let requestID: RequestID
    public let protocolVersion: UInt16
    public let operation: FrameOperation
    public let code: PrivilegedIPCErrorCode

    init(requestID: RequestID, protocolVersion: UInt16, operation: FrameOperation, code: PrivilegedIPCErrorCode) {
        self.requestID = requestID
        self.protocolVersion = protocolVersion
        self.operation = operation
        self.code = code
    }
}
