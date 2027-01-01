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
    /// Whether the helper agreed on the version that a start needs. An older
    /// one still reports its health, stops engines, pauses and resumes.
    public var canStartEngines: Bool { PrivilegedIPCWireContract.isRouteSlice(selectedProtocolVersion) }

    public func startEngine(_ request: consuming EngineStartRequest) async throws -> EngineStartResult {
        try requireVersion(for: .engineStart)
        // The app never falls back to a connection without routes: a helper
        // that agreed on a lower version gets no start, and so no credentials.
        guard canStartEngines else {
            throw PrivilegedHelperClientError.protocolError(CodecErrorCatalog.payload(for: .noCommonProtocolVersion))
        }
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

    /// Starts an OpenVPN engine. `channel` is the runner's end of its channel
    /// to the app; the caller closes it when this returns or throws. On a
    /// session without OpenVPN nothing is sent, because an unknown method
    /// would end the connection and every VPN on it.
    public func startOpenVPNEngine(
        _ request: consuming EngineStartOpenVPNRequest, channel: FileHandle
    ) async throws -> EngineStartOpenVPNResult {
        try requireVersion(for: .engineStartOpenVPN)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeEngineStartOpenVPNRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .engineStartOpenVPN, channel: channel)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeEngineStartOpenVPN)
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
        let openVPN = PrivilegedIPCWireContract.hasOpenVPN(selectedProtocolVersion)
        let status = try Self.engineResult(body) {
            try ResultPayloadDecoders.decodeEngineStatus($0, routeSlice: routeSlice, openVPN: openVPN)
        }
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

    /// Only a route-slice session has it.
    public func setInternet(_ request: consuming EngineInternetRequest) async throws -> EngineInternetResult {
        try requireVersion(for: .engineInternet)
        let requestID = RequestID()
        let frame = try Self.encoded {
            try WireEnvelopeCodec.encodeEngineInternetRequest(
                requestID: requestID, protocolVersion: selectedProtocolVersion, request: request
            )
        }
        _ = consume request
        let body = try await sendSecretFrame(frame, requestID: requestID, operation: .engineInternet)
        return try Self.engineResult(body, ResultPayloadDecoders.decodeEngineInternet)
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
