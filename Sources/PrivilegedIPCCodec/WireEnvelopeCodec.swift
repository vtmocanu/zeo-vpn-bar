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
/// which decodes atomically. `decodeRequest` returns a transport error when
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

    /// Decodes a request frame with every payload member as plain JSON.
    /// Package-only: the helper's single entry point is `decodeRequest`, which
    /// keeps secret paths out of the tree; tests use this one to inspect frames
    /// they built themselves.
    package static func decodeRequestFrame(_ data: Data) -> RequestFrameResult {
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
        return decodeRequestHeader(root)
    }

    /// Applies the envelope header rules to a parsed request root.
    static func decodeRequestHeader(_ root: JSONValue) -> RequestFrameResult {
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
