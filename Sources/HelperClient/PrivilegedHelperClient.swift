import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec

/// The unprivileged app's high-level client for the privileged helper.
///
/// It owns the negotiated protocol version, builds canonical request frames,
/// correlates replies by request ID, and maps replies to typed results or the
/// bounded error set. `negotiate` and `health` are live in M4; lease and
/// lifecycle calls are built on `perform` and their live behaviour arrives with
/// the M5 coordinator.
public actor PrivilegedHelperClient {
    private let transport: PrivilegedIPCTransport
    private let clientVersions: SupportedProtocolVersions
    private var negotiatedVersion = PrivilegedIPCWireContract.negotiationProtocolVersion

    public init(
        transport: PrivilegedIPCTransport,
        supportedProtocolVersions: [UInt16] = PrivilegedIPCWireContract.supportedProtocolVersions
    ) throws {
        self.transport = transport
        self.clientVersions = try SupportedProtocolVersions(supportedProtocolVersions)
    }

    /// The version selected by the last successful negotiation, or `0` before one.
    public var selectedProtocolVersion: UInt16 { negotiatedVersion }

    /// Selects an operation-protocol version. Must succeed before any other call.
    @discardableResult
    public func negotiate() async throws -> NegotiateResult {
        let payload = PayloadEncoders.negotiateRequestPayload(
            NegotiateRequest(supportedProtocolVersions: clientVersions)
        )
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
            negotiatedVersion = negotiated.selectedProtocolVersion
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
    /// M5 lease/lifecycle calls build their typed requests and results on this.
    public func perform(operation: PrivilegedIPCOperation, payload: JSONValue) async throws -> ResponseBody {
        let frame = try await roundTrip(
            protocolVersion: negotiatedVersion,
            operation: operation,
            payload: payload
        )
        guard frame.operation == operation else { throw PrivilegedHelperClientError.malformedResponse }
        return frame.body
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
        return frame
    }
}
