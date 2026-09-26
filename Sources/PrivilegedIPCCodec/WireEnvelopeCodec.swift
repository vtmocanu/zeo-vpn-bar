import Foundation
import PrivilegedIPC
import VPNCore

/// The result of decoding an untrusted request frame at the transport boundary.
public enum RequestFrameResult: Sendable {
    /// The frame is not a usable wire-v1 envelope; reply with nil `Data` and the
    /// transport `NSError` for this code.
    case transportError(PrivilegedIPCTransportErrorCode)
    /// A well-formed wire-v1 envelope. All remaining validation is semantic and
    /// must reply with a bounded response envelope, never a transport error.
    case decoded(DecodedRequestFrame)
}

/// A well-formed wire-v1 request envelope: the header fields are structurally
/// valid and the payload is an object. The operation may still be unknown, and
/// the payload contents are unvalidated (that is per-operation semantic work).
public struct DecodedRequestFrame: Sendable {
    public let requestID: RequestID
    public let protocolVersion: UInt16
    public let operation: FrameOperation
    public let payload: JSONValue
}

/// A request operation that is either one of the frozen request operations or an
/// unrecognized token. An unknown token is never echoed back to the peer.
public enum FrameOperation: Equatable, Sendable {
    case known(PrivilegedIPCOperation)
    case unknown
}

/// The semantic body of a response envelope.
public enum ResponseBody: Sendable {
    case success(JSONValue)
    case failure(PrivilegedIPCErrorPayload)
}

/// A decoded response envelope (client side).
public struct DecodedResponseFrame: Sendable {
    public let requestID: RequestID
    public let protocolVersion: UInt16
    public let operation: PrivilegedIPCOperation
    public let body: ResponseBody
}

public enum ResponseDecodeError: Error, Equatable, Sendable {
    case malformed
}

/// Strict, bounded encode/decode for the wire envelope shared by client and
/// helper.
///
/// The transport/semantic split is deliberate and drawn at the envelope header,
/// which decodes atomically. `decodeRequestFrame` returns a transport error when
/// the bytes are not one valid strict-JSON document (`invalidFrame`) or not a
/// well-formed wire-v1 envelope (`unsupportedWireEnvelope`). "Well-formed" means
/// the exact five envelope keys, `wireEnvelopeVersion` == 1, a canonical
/// `requestID`, a `protocolVersion` in `UInt16` range, an `operation` of string
/// type, and a `payload` that is an object. A malformed or out-of-range header
/// field therefore maps to `unsupportedWireEnvelope` (code 2) EVEN WHEN a valid
/// `requestID` was parsed: the header is accepted or rejected as a whole, not
/// field by field. Only past a well-formed header is validation semantic: an
/// unknown operation token or bad payload contents travel back as a bounded
/// response envelope with nil `NSError`.
public enum WireEnvelopeCodec {
    // MARK: Request decode (helper, untrusted input)

    public static func decodeRequestFrame(_ data: Data) -> RequestFrameResult {
        // Charge the byte cap before touching the bytes as UTF-8.
        guard data.count <= PrivilegedIPCWireContract.maximumFrameBytes else {
            return .transportError(.invalidFrame)
        }
        let root: JSONValue
        do {
            root = try StrictJSONParser.parse(data)
        } catch {
            return .transportError(.invalidFrame)
        }

        guard root.objectKeys == Set(PrivilegedIPCWireContract.envelopeKeys) else {
            return .transportError(.unsupportedWireEnvelope)
        }
        guard let wireVersion = root.member("wireEnvelopeVersion").flatMap(CodecScalars.uint16(from:)),
              wireVersion == PrivilegedIPCWireContract.wireEnvelopeVersion else {
            return .transportError(.unsupportedWireEnvelope)
        }
        guard let requestID = root.member("requestID").flatMap(CodecScalars.requestID(from:)) else {
            return .transportError(.unsupportedWireEnvelope)
        }
        guard let protocolVersion = root.member("protocolVersion").flatMap(CodecScalars.uint16(from:)) else {
            return .transportError(.unsupportedWireEnvelope)
        }
        guard let operationToken = root.member("operation").flatMap(CodecScalars.string(from:)) else {
            return .transportError(.unsupportedWireEnvelope)
        }
        guard let payload = root.member("payload"), case .object = payload else {
            return .transportError(.unsupportedWireEnvelope)
        }

        let operation: FrameOperation
        if let known = PrivilegedIPCOperation(rawValue: operationToken), known.isRequestOperation {
            operation = .known(known)
        } else {
            operation = .unknown
        }

        return .decoded(
            DecodedRequestFrame(
                requestID: requestID,
                protocolVersion: protocolVersion,
                operation: operation,
                payload: payload
            )
        )
    }

    // MARK: Request encode (client)

    public static func encodeRequestFrame(
        requestID: RequestID,
        protocolVersion: UInt16,
        operation: PrivilegedIPCOperation,
        payload: JSONValue
    ) -> Data {
        let envelope = JSONValue.object([
            "operation": .string(operation.rawValue),
            "payload": payload,
            "protocolVersion": CodecScalars.numberToken(protocolVersion),
            "requestID": .string(requestID.rawValue),
            "wireEnvelopeVersion": CodecScalars.numberToken(PrivilegedIPCWireContract.wireEnvelopeVersion),
        ])
        return CanonicalJSONWriter.data(from: envelope)
    }

    // MARK: Response encode (helper)

    public static func encodeResponseFrame(
        requestID: RequestID,
        protocolVersion: UInt16,
        operation: PrivilegedIPCOperation,
        body: ResponseBody
    ) -> Data {
        let payload: JSONValue
        switch body {
        case .success(let result):
            payload = .object([
                "error": .null,
                "result": result,
                "status": .string(PrivilegedIPCResponseStatus.ok.rawValue),
            ])
        case .failure(let error):
            payload = .object([
                "error": .object([
                    "code": .string(error.code.rawValue),
                    "retryable": .bool(error.retryable),
                ]),
                "result": .null,
                "status": .string(PrivilegedIPCResponseStatus.error.rawValue),
            ])
        }
        let envelope = JSONValue.object([
            "operation": .string(operation.rawValue),
            "payload": payload,
            "protocolVersion": CodecScalars.numberToken(protocolVersion),
            "requestID": .string(requestID.rawValue),
            "wireEnvelopeVersion": CodecScalars.numberToken(PrivilegedIPCWireContract.wireEnvelopeVersion),
        ])
        return CanonicalJSONWriter.data(from: envelope)
    }

    // MARK: Response decode (client)

    public static func decodeResponseFrame(_ data: Data) throws -> DecodedResponseFrame {
        guard data.count <= PrivilegedIPCWireContract.maximumFrameBytes else {
            throw ResponseDecodeError.malformed
        }
        let root: JSONValue
        do {
            root = try StrictJSONParser.parse(data)
        } catch {
            throw ResponseDecodeError.malformed
        }
        guard root.objectKeys == Set(PrivilegedIPCWireContract.envelopeKeys),
              let wireVersion = root.member("wireEnvelopeVersion").flatMap(CodecScalars.uint16(from:)),
              wireVersion == PrivilegedIPCWireContract.wireEnvelopeVersion,
              let requestID = root.member("requestID").flatMap(CodecScalars.requestID(from:)),
              let protocolVersion = root.member("protocolVersion").flatMap(CodecScalars.uint16(from:)),
              let operationToken = root.member("operation").flatMap(CodecScalars.string(from:)),
              let operation = PrivilegedIPCOperation(rawValue: operationToken),
              let payload = root.member("payload") else {
            throw ResponseDecodeError.malformed
        }

        let body = try decodeResponseBody(payload)
        return DecodedResponseFrame(
            requestID: requestID,
            protocolVersion: protocolVersion,
            operation: operation,
            body: body
        )
    }

    private static func decodeResponseBody(_ payload: JSONValue) throws -> ResponseBody {
        guard payload.objectKeys == Set(PrivilegedIPCWireContract.responsePayloadKeys),
              let statusToken = payload.member("status").flatMap(CodecScalars.string(from:)),
              let status = PrivilegedIPCResponseStatus(rawValue: statusToken),
              let result = payload.member("result"),
              let error = payload.member("error") else {
            throw ResponseDecodeError.malformed
        }

        switch status {
        case .ok:
            guard case .null = error, !isNull(result) else { throw ResponseDecodeError.malformed }
            return .success(result)
        case .error:
            guard case .null = result else { throw ResponseDecodeError.malformed }
            return .failure(try decodeErrorPayload(error))
        }
    }

    private static func decodeErrorPayload(_ value: JSONValue) throws -> PrivilegedIPCErrorPayload {
        guard value.objectKeys == Set(PrivilegedIPCWireContract.errorKeys),
              let codeToken = value.member("code").flatMap(CodecScalars.string(from:)),
              let code = PrivilegedIPCErrorCode(rawValue: codeToken),
              case .bool(let retryable)? = value.member("retryable") else {
            throw ResponseDecodeError.malformed
        }
        return PrivilegedIPCErrorPayload(code: code, retryable: retryable)
    }

    private static func isNull(_ value: JSONValue) -> Bool {
        if case .null = value { return true }
        return false
    }
}

/// The payload members whose values are secrets on every frame, whatever its
/// operation.
enum SecretPath {
    static let keys: Set<String> = ["certificatePassphrase", "cookie", "pkcs12Chunks"]
}

extension WireEnvelopeCodec {
    /// Decodes an untrusted request frame.
    ///
    /// M1 stub, failing closed: it never returns `.engineStart`. A frame with
    /// any secret key in its payload is refused (`unknownOperation` for an
    /// unknown operation, `invalidRequest` otherwise), an `engine.start` is
    /// refused with `invalidRequest`, and everything else decodes as today.
    /// The secret-aware in-place parse replaces this body later; until then
    /// only tests reach it with a secret key, and they use sentinel values.
    public static func decodeRequest(_ data: Data) -> RequestFrameDecodeResult {
        switch decodeRequestFrame(data) {
        case .transportError(let code):
            return .transportError(code)
        case .decoded(let frame):
            let hasSecretKey = frame.payload.objectKeys.map { !$0.isDisjoint(with: SecretPath.keys) } ?? false
            if hasSecretKey || frame.operation == .known(.engineStart) {
                let code: PrivilegedIPCErrorCode = frame.operation == .unknown ? .unknownOperation : .invalidRequest
                return .refused(
                    RefusedRequestFrame(
                        requestID: frame.requestID,
                        protocolVersion: frame.protocolVersion,
                        operation: frame.operation,
                        code: code
                    )
                )
            }
            return .generic(frame)
        }
    }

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

    /// Encodes an `engine.stop` request frame into wipeable storage. M1 stub:
    /// always throws `internalFailure`.
    public static func encodeEngineStopRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStopRequest
    ) throws -> SecretBytes {
        throw CodecSemanticError(.internalFailure)
    }
}
