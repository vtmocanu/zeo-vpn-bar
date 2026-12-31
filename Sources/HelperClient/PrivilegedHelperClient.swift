import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore

/// The unprivileged app's high-level client for the privileged helper.
///
/// It owns the negotiated protocol version, builds canonical request frames,
/// correlates replies by request ID, and maps replies to typed results or the
/// bounded error set. Typed lease and lifecycle calls are built on `perform`.
public actor PrivilegedHelperClient {
    private let transport: PrivilegedIPCTransport
    private let clientVersions: SupportedProtocolVersions
    private var negotiatedVersion = PrivilegedIPCWireContract.negotiationProtocolVersion
    /// The connection that ``negotiatedVersion`` was agreed on. Nil when it was
    /// replaced or interrupted meanwhile, so that it is not certain.
    private var negotiatedConnection: HelperConnectionNumber?

    public init(
        transport: PrivilegedIPCTransport,
        supportedProtocolVersions: [UInt16] = PrivilegedIPCWireContract.supportedProtocolVersions
    ) throws {
        self.transport = transport
        self.clientVersions = try SupportedProtocolVersions(supportedProtocolVersions)
    }

    /// The version selected by the last successful negotiation, or `0` before one.
    public var selectedProtocolVersion: UInt16 { negotiatedVersion }

    /// The connection that the next request goes over.
    public nonisolated var helperConnection: HelperConnectionNumber { transport.helperConnection }

    /// Selects an operation-protocol version. Must succeed before any other call.
    @discardableResult
    public func negotiate() async throws -> NegotiateResult {
        let payload = PayloadEncoders.negotiateRequestPayload(
            NegotiateRequest(supportedProtocolVersions: clientVersions)
        )
        let connection = transport.helperConnection
        let frame = try await roundTrip(
            protocolVersion: PrivilegedIPCWireContract.negotiationProtocolVersion,
            operation: .negotiate,
            payload: payload
        )
        guard frame.operation == .negotiate else { throw PrivilegedHelperClientError.malformedResponse }
        switch frame.body {
        case .failure(let error):
            throw PrivilegedHelperClientError.protocolError(error)
        case .success(let result):
            let negotiated: NegotiateResult
            do {
                negotiated = try ResultPayloadDecoders.decodeNegotiate(result)
            } catch {
                throw PrivilegedHelperClientError.malformedResponse
            }
            // A helper from another build may select a version this client
            // never offered; speaking it would be a protocol never agreed to.
            guard clientVersions.values.contains(negotiated.selectedProtocolVersion) else {
                throw PrivilegedHelperClientError.malformedResponse
            }
            negotiatedVersion = negotiated.selectedProtocolVersion
            negotiatedConnection = transport.helperConnection == connection ? connection : nil
            return negotiated
        }
    }

    /// Reports bounded helper health after negotiation.
    public func health() async throws -> HealthResult {
        let body = try await perform(operation: .health, payload: PayloadEncoders.healthRequestPayload())
        switch body {
        case .failure(let error):
            throw PrivilegedHelperClientError.protocolError(error)
        case .success(let result):
            do {
                return try ResultPayloadDecoders.decodeHealth(result)
            } catch {
                throw PrivilegedHelperClientError.malformedResponse
            }
        }
    }

    /// Sends a post-negotiation operation and returns its bounded response body.
    /// The typed lease/lifecycle calls build their requests and results on this.
    public func perform(operation: PrivilegedIPCOperation, payload: JSONValue) async throws -> ResponseBody {
        let frame = try await roundTrip(
            protocolVersion: negotiatedVersion,
            operation: operation,
            payload: payload
        )
        guard frame.operation == operation else { throw PrivilegedHelperClientError.malformedResponse }
        return frame.body
    }

    /// Sends one secret-bearing frame and returns the response body.
    ///
    /// The transport takes `Data`, so the frame is copied exactly once into
    /// `frame`, which is never stored elsewhere by the client. After `send`
    /// returns or throws, `frame`'s bytes are wiped through its own storage:
    /// a transport that kept a reference to the same `Data` sees the wipe
    /// too, which a copy-on-write mutation would miss. The helper's own copy
    /// and XPC's are the documented residual.
    func sendSecretFrame(
        _ secret: consuming SecretBytes,
        requestID: RequestID,
        operation: PrivilegedIPCOperation,
        channel: FileHandle? = nil
    ) async throws -> ResponseBody {
        let frame = secret.withUnsafeBytes { Data($0) }
        _ = consume secret
        defer { Self.wipe(frame) }
        let responseData: Data
        do {
            responseData = if let channel {
                try await sendFrame(frame, channel)
            } else {
                try await transport.send(frame)
            }
        } catch {
            throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
        }
        let response: DecodedResponseFrame
        do {
            response = try WireEnvelopeCodec.decodeResponseFrame(responseData)
        } catch {
            throw PrivilegedHelperClientError.malformedResponse
        }
        guard response.requestID == requestID else { throw PrivilegedHelperClientError.requestIDMismatch }
        guard response.operation == operation else { throw PrivilegedHelperClientError.malformedResponse }
        try rejectRouteSliceOnly(response.body)
        return response.body
    }

    private func sendFrame(_ frame: Data, _ channel: FileHandle) async throws -> Data {
        guard let negotiatedConnection else { throw PrivilegedHelperClientError.helperUnavailableOrUntrusted }
        return try await transport.send(frame, channel: channel, over: negotiatedConnection)
    }

    /// Zeroes the bytes of `frame`'s storage in place, without triggering a
    /// copy-on-write, so every `Data` sharing that storage is wiped.
    static func wipe(_ frame: Data) {
        frame.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress, !bytes.isEmpty else { return }
            _ = memset_s(UnsafeMutableRawPointer(mutating: base), bytes.count, 0, bytes.count)
        }
    }

    private func roundTrip(
        protocolVersion: UInt16,
        operation: PrivilegedIPCOperation,
        payload: JSONValue
    ) async throws -> DecodedResponseFrame {
        let requestID = RequestID()
        let request = WireEnvelopeCodec.encodeRequestFrame(
            requestID: requestID,
            protocolVersion: protocolVersion,
            operation: operation,
            payload: payload
        )
        let responseData: Data
        do {
            responseData = try await transport.send(request)
        } catch {
            // Every transport failure collapses to one actionable state.
            throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
        }
        let frame: DecodedResponseFrame
        do {
            frame = try WireEnvelopeCodec.decodeResponseFrame(responseData)
        } catch {
            throw PrivilegedHelperClientError.malformedResponse
        }
        guard frame.requestID == requestID else {
            throw PrivilegedHelperClientError.requestIDMismatch
        }
        try rejectRouteSliceOnly(frame.body)
        return frame
    }

    /// A route-slice-only error code is malformed outside a route-slice
    /// session.
    func rejectRouteSliceOnly(_ body: ResponseBody) throws {
        guard case .failure(let error) = body, error.code.isRouteSliceOnly else { return }
        guard PrivilegedIPCWireContract.isRouteSlice(negotiatedVersion) else { throw PrivilegedHelperClientError.malformedResponse }
    }
}
