import Foundation
import PrivilegedIPC
import VPNCore

extension WireEnvelopeCodec {
    /// Encodes an `engine.start` request frame into wipeable storage. M1 stub:
    /// always throws `internalFailure`.
    public static func encodeEngineStartRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStartRequest
    ) throws -> SecretBytes {
        throw CodecSemanticError(.internalFailure)
    }

    /// Encodes an `engine.status` request frame into wipeable storage. M1
    /// stub: always throws `internalFailure`.
    public static func encodeEngineStatusRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStatusRequest
    ) throws -> SecretBytes {
        throw CodecSemanticError(.internalFailure)
    }

    /// Encodes an `engine.stop` request frame into wipeable storage. M1
    /// stub: always throws `internalFailure`.
    public static func encodeEngineStopRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStopRequest
    ) throws -> SecretBytes {
        throw CodecSemanticError(.internalFailure)
    }
}
