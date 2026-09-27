import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec

/// Per-connection request router for the privileged helper.
///
/// It owns the connection's negotiation state and is the single place that turns
/// a decoded request into a bounded response. A hostile or malformed frame that
/// cannot be correlated becomes a transport `NSError`; every well-formed wire-v1
/// envelope, including unknown operations and payload errors, becomes a bounded
/// response envelope with a nil `NSError`.
///
/// Only `negotiate` and `health` are serviced natively. Lease, lifecycle and
/// engine operations are recognized (so they are never `unknownOperation` on a
/// session that has them), gated on negotiation, protocol version and the
/// operation's introducing version, then routed to the coordinator seam.
/// Engine operations answer `internalFailure` until engine supervision lands.
public final class HelperRequestRouter: @unchecked Sendable {
    private let helperVersions: SupportedProtocolVersions
    private let healthProvider: HelperHealthProviding
    private let coordinator: PrivilegedOperationCoordinating?
    private let lock = NSLock()
    private var negotiatedVersion = PrivilegedIPCWireContract.negotiationProtocolVersion

    public init(
        healthProvider: HelperHealthProviding = FoundationHealthProvider(),
        coordinator: PrivilegedOperationCoordinating? = nil
    ) {
        // The helper's supported list is frozen in the wire contract and is a
        // valid non-empty ascending set, so construction cannot fail.
        self.helperVersions = (try? SupportedProtocolVersions(
            PrivilegedIPCWireContract.supportedProtocolVersions
        )) ?? Self.fallbackVersions
        self.healthProvider = healthProvider
        self.coordinator = coordinator
    }

    private static let fallbackVersions = try! SupportedProtocolVersions([1])

    /// Transport boundary. Returns exactly one non-nil value: response `Data`
    /// for any correlatable request, or a transport `NSError` otherwise.
    public func handle(_ data: Data) -> (Data?, NSError?) {
        let result = WireEnvelopeCodec.decodeRequest(data)
        switch consume result {
        case .transportError(let code):
            return (nil, code.error)
        case .generic(let frame):
            return (respond(to: frame), nil)
        case .engineStart(let frame):
            let header = FrameHeader(
                requestID: frame.requestID,
                protocolVersion: frame.protocolVersion,
                operation: .known(.engineStart)
            )
            _ = consume frame
            return (route(header, .engineStart), nil)
        case .refused(let refused):
            let header = FrameHeader(
                requestID: refused.requestID,
                protocolVersion: refused.protocolVersion,
                operation: refused.operation
            )
            return (route(header, .refused(refused.code)), nil)
        }
    }

    /// Semantic boundary for a secret-free frame. Always returns a bounded
    /// response envelope. Internal: `handle(_:)` is the only public entry, so
    /// every frame passes the secret-aware decode first.
    func respond(to frame: DecodedRequestFrame) -> Data {
        route(
            FrameHeader(requestID: frame.requestID, protocolVersion: frame.protocolVersion, operation: frame.operation),
            .dispatch(frame.payload)
        )
    }

    /// The correlation header of a request, whatever its decode outcome.
    private struct FrameHeader {
        let requestID: RequestID
        let protocolVersion: UInt16
        let operation: FrameOperation
    }

    /// What decode left for the operation's handler.
    private enum Disposition {
        /// A secret-free payload for the handler to decode.
        case dispatch(JSONValue)
        /// Decode already decided this code. It is answered exactly where the
        /// operation's own handler would answer a payload that failed to
        /// decode with it, so a secret key never changes which check fires
        /// first.
        case refused(PrivilegedIPCErrorCode)
        /// A decoded `engine.start`.
        case engineStart
    }

    private func route(_ frame: FrameHeader, _ disposition: Disposition) -> Data {
        lock.lock()
        defer { lock.unlock() }

        switch frame.operation {
        case .unknown:
            // Never reflect the attacker-controlled operation token.
            return failure(frame, operation: .error, version: currentResponseVersion(), code: .unknownOperation)
        case .known(let operation):
            switch operation {
            case .negotiate:
                return handleNegotiate(frame, disposition)
            case .health:
                return handleHealth(frame, disposition)
            case .leaseCreate, .leaseQuery, .leaseRemove, .leaseRecover,
                 .lifecycleBeginUnregister, .lifecycleCancelUnregister,
                 .engineStart, .engineStatus, .engineStop:
                return handleGated(frame, operation: operation, disposition)
            case .error:
                // `error` is response-only; it is filtered to `.unknown` on decode.
                return failure(frame, operation: .error, version: currentResponseVersion(), code: .unknownOperation)
            }
        }
    }

    // MARK: Native handlers

    private func handleNegotiate(_ frame: FrameHeader, _ disposition: Disposition) -> Data {
        let version = PrivilegedIPCWireContract.negotiationProtocolVersion
        // Negotiation is reserved to protocol version 0.
        guard frame.protocolVersion == version else {
            return failure(frame, operation: .negotiate, version: version, code: .invalidRequest)
        }
        let request: NegotiateRequest
        do {
            request = try RequestPayloadDecoders.decodeNegotiate(try Self.payload(disposition))
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .negotiate, version: version, code: error.code)
        } catch {
            return failure(frame, operation: .negotiate, version: version, code: .invalidRequest)
        }

        guard let selected = highestCommonVersion(request.supportedProtocolVersions) else {
            return failure(frame, operation: .negotiate, version: version, code: .noCommonProtocolVersion)
        }
        guard let result = try? NegotiateResult(
            selectedProtocolVersion: selected,
            supportedProtocolVersions: helperVersions
        ) else {
            return failure(frame, operation: .negotiate, version: version, code: .internalFailure)
        }
        negotiatedVersion = selected
        return success(frame, operation: .negotiate, version: version, result: PayloadEncoders.negotiateResultPayload(result))
    }

    private func handleHealth(_ frame: FrameHeader, _ disposition: Disposition) -> Data {
        guard negotiatedVersion != PrivilegedIPCWireContract.negotiationProtocolVersion else {
            return failure(
                frame,
                operation: .health,
                version: PrivilegedIPCWireContract.negotiationProtocolVersion,
                code: .notNegotiated
            )
        }
        guard frame.protocolVersion == negotiatedVersion else {
            return failure(frame, operation: .health, version: negotiatedVersion, code: .protocolVersionMismatch)
        }
        do {
            _ = try RequestPayloadDecoders.decodeHealth(try Self.payload(disposition))
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .health, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: .health, version: negotiatedVersion, code: .invalidRequest)
        }
        let result = healthProvider.currentHealth()
        return success(frame, operation: .health, version: negotiatedVersion, result: PayloadEncoders.healthResultPayload(result))
    }

    /// Lease, lifecycle and engine operations: negotiation, then the frame's
    /// version, then the operation's introducing version, then the refused
    /// code or dispatch.
    private func handleGated(_ frame: FrameHeader, operation: PrivilegedIPCOperation, _ disposition: Disposition) -> Data {
        guard negotiatedVersion != PrivilegedIPCWireContract.negotiationProtocolVersion else {
            return failure(
                frame,
                operation: operation,
                version: PrivilegedIPCWireContract.negotiationProtocolVersion,
                code: .notNegotiated
            )
        }
        guard frame.protocolVersion == negotiatedVersion else {
            return failure(frame, operation: operation, version: negotiatedVersion, code: .protocolVersionMismatch)
        }
        guard negotiatedVersion >= operation.introducedInProtocolVersion else {
            // Byte-identical to an older helper's answer to an unknown token.
            return failure(frame, operation: .error, version: negotiatedVersion, code: .unknownOperation)
        }

        let payload: JSONValue
        switch disposition {
        case .refused(let code):
            return failure(frame, operation: operation, version: negotiatedVersion, code: code)
        case .engineStart:
            // Engine supervision is not implemented yet.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        case .dispatch(let decoded):
            payload = decoded
        }

        switch operation {
        case .engineStart:
            // A decoded engine.start never arrives as a generic payload.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .invalidRequest)
        case .engineStatus, .engineStop:
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        default:
            break
        }
        guard let coordinator else {
            // A router built without a coordinator cannot service leases.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        }
        let body = coordinator.handle(
            operation: operation,
            payload: payload,
            requestID: frame.requestID,
            negotiatedVersion: negotiatedVersion
        )
        return WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: negotiatedVersion,
            operation: operation,
            body: body
        )
    }

    /// The payload to decode, or the code decode already decided.
    private static func payload(_ disposition: Disposition) throws -> JSONValue {
        switch disposition {
        case .dispatch(let payload):
            return payload
        case .refused(let code):
            throw CodecSemanticError(code)
        case .engineStart:
            throw CodecSemanticError(.invalidRequest)
        }
    }

    // MARK: Helpers

    private func currentResponseVersion() -> UInt16 { negotiatedVersion }

    private func highestCommonVersion(_ clientVersions: SupportedProtocolVersions) -> UInt16? {
        let clientSet = Set(clientVersions.values)
        return helperVersions.values.filter(clientSet.contains).max()
    }

    private func success(
        _ frame: FrameHeader,
        operation: PrivilegedIPCOperation,
        version: UInt16,
        result: JSONValue
    ) -> Data {
        WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: version,
            operation: operation,
            body: .success(result)
        )
    }

    private func failure(
        _ frame: FrameHeader,
        operation: PrivilegedIPCOperation,
        version: UInt16,
        code: PrivilegedIPCErrorCode
    ) -> Data {
        WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: version,
            operation: operation,
            body: .failure(CodecErrorCatalog.payload(for: code))
        )
    }
}
