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
    /// Negotiates and reads the health of a helper that can start VPNs. An
    /// older helper answers, but on a version without routes: to call it ready
    /// would offer a Connect that it can only refuse.
    public func healthForStarting() async throws -> HealthResult {
        try await negotiate()
        try requireStartVersion()
        return try await health()
    }

    /// The app never falls back to a connection without routes: a helper that
    /// agreed on a lower version gets no start, and so no credentials.
    private func requireStartVersion() throws {
        guard PrivilegedIPCWireContract.isRouteSlice(selectedProtocolVersion) else {
            throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .noCommonProtocolVersion))
        }
    }

    public func startEngine(_ request: consuming EngineStartRequest) async throws -> EngineStartResult {
        try requireVersion(for: .engineStart)
        try requireStartVersion()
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
        let routeSlice = PrivilegedIPCWireContract.isRouteSlice(selectedProtocolVersion)
        let status = try Self.engineResult(body) { try ResultPayloadDecoders.decodeEngineStatus($0, routeSlice: routeSlice) }
        // A route-slice-only exit reason is malformed outside a route-slice session.
        if status.exitReason?.isRouteSliceOnly == true, !PrivilegedIPCWireContract.isRouteSlice(selectedProtocolVersion) {
            throw PrivilegedHelperClientError.malformedResponse
        }
        return status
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

    /// Only a route-slice session has it.
    public func reconnectEngine(_ request: consuming EngineReconnectRequest) async throws -> EngineReconnectResult {
        try requireVersion(for: .engineReconnect)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeEngineReconnectRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .engineReconnect)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeEngineReconnect)
    }

    // MARK: Approving a VPN's names. Only a route-slice session has these.

    public func approveDNS(_ request: consuming DNSApproveRequest) async throws -> DNSApproveResult {
        try requireVersion(for: .dnsApprove)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeDNSApproveRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .dnsApprove)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeDNSApprove)
    }

    public func dnsApproval(_ request: DNSApprovalRequest) async throws -> DNSApprovalResult {
        try requireVersion(for: .dnsApproval)
        let body = try await perform(operation: .dnsApproval, payload: PayloadEncoders.dnsApprovalRequestPayload(request))
        return try Self.engineResult(body, ResultPayloadDecoders.decodeDNSApproval)
    }

    public func withdrawDNS(_ request: DNSWithdrawRequest) async throws -> DNSWithdrawResult {
        try requireVersion(for: .dnsWithdraw)
        let body = try await perform(operation: .dnsWithdraw, payload: PayloadEncoders.dnsWithdrawRequestPayload(request))
        return try Self.engineResult(body, ResultPayloadDecoders.decodeDNSWithdraw)
    }

    // MARK: Helpers

    private func requireVersion(for operation: PrivilegedIPCOperation) throws {
        guard selectedProtocolVersion != PrivilegedIPCWireContract.negotiationProtocolVersion else {
            throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .notNegotiated))
        }
        guard operation.isAvailable(in: selectedProtocolVersion) else {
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
