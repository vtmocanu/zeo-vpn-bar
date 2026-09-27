import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore

/// Engine calls (operation protocol v2). Each takes a consuming move-only
/// request, encodes it straight into wipeable storage (never a `JSONValue`),
/// and sends it once. Before negotiation the call throws `notNegotiated`, and
/// on a session negotiated below the operation's protocol version it throws
/// `unknownOperation`, as the helper would answer; either way nothing is sent.
extension PrivilegedHelperClient {
    public func startEngine(_ request: consuming EngineStartRequest) async throws -> EngineStartResult {
        try requireVersion(for: .engineStart)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeEngineStartRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .engineStart)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeEngineStart)
    }

    public func engineStatus(_ request: consuming EngineStatusRequest) async throws -> EngineStatusResult {
        try requireVersion(for: .engineStatus)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeEngineStatusRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .engineStatus)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeEngineStatus)
    }

    public func stopEngine(_ request: consuming EngineStopRequest) async throws -> EngineStopResult {
        try requireVersion(for: .engineStop)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeEngineStopRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .engineStop)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeEngineStop)
    }

    // MARK: Helpers

    private func requireVersion(for operation: PrivilegedIPCOperation) throws {
        guard selectedProtocolVersion != PrivilegedIPCWireContract.negotiationProtocolVersion else {
            throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .notNegotiated))
        }
        guard selectedProtocolVersion >= operation.introducedInProtocolVersion else {
            throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .unknownOperation))
        }
    }

    /// An encoder failure is the client's own internal failure.
    private static func encoded(_ encode: () throws -> SecretBytes) throws -> SecretBytes {
        do {
            return try encode()
        } catch {
            throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .internalFailure))
        }
    }

    private static func engineResult<Result>(
        _ body: ResponseBody,
        _ decoder: (JSONValue) throws -> Result
    ) throws -> Result {
        switch body {
        case .failure(let error):
            throw PrivilegedHelperClientError.protocolError(error)
        case .success(let result):
            do {
                return try decoder(result)
            } catch {
                throw PrivilegedHelperClientError.malformedResponse
            }
        }
    }
}
