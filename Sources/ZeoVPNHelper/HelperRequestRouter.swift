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
/// Only `negotiate` and `health` are serviced natively in M4. Lease and
/// lifecycle operations are recognized (so they are never `unknownOperation`),
/// gated on negotiation and protocol version, then routed to the M5 coordinator
/// seam.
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
        switch WireEnvelopeCodec.decodeRequestFrame(data) {
        case .transportError(let code):
            return (nil, code.error)
        case .decoded(let frame):
            return (respond(to: frame), nil)
        }
    }

    /// Semantic boundary. Always returns a bounded response envelope.
    public func respond(to frame: DecodedRequestFrame) -> Data {
        lock.lock()
        defer { lock.unlock() }

        switch frame.operation {
        case .unknown:
            // Never reflect the attacker-controlled operation token.
            return failure(frame, operation: .error, version: currentResponseVersion(), code: .unknownOperation)
        case .known(let operation):
            switch operation {
            case .negotiate:
                return handleNegotiate(frame)
            case .health:
                return handleHealth(frame)
            case .leaseCreate, .leaseQuery, .leaseRemove, .leaseRecover,
                 .lifecycleBeginUnregister, .lifecycleCancelUnregister:
                return handleCoordinated(frame, operation: operation)
            case .error:
                // `error` is response-only; it is filtered to `.unknown` on decode.
                return failure(frame, operation: .error, version: currentResponseVersion(), code: .unknownOperation)
            }
        }
    }

    // MARK: Native handlers

    private func handleNegotiate(_ frame: DecodedRequestFrame) -> Data {
        let version = PrivilegedIPCWireContract.negotiationProtocolVersion
        // Negotiation is reserved to protocol version 0.
        guard frame.protocolVersion == version else {
            return failure(frame, operation: .negotiate, version: version, code: .invalidRequest)
        }
        let request: NegotiateRequest
        do {
            request = try RequestPayloadDecoders.decodeNegotiate(frame.payload)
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

    private func handleHealth(_ frame: DecodedRequestFrame) -> Data {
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
            _ = try RequestPayloadDecoders.decodeHealth(frame.payload)
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .health, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: .health, version: negotiatedVersion, code: .invalidRequest)
        }
        let result = healthProvider.currentHealth()
        return success(frame, operation: .health, version: negotiatedVersion, result: PayloadEncoders.healthResultPayload(result))
    }

    private func handleCoordinated(_ frame: DecodedRequestFrame, operation: PrivilegedIPCOperation) -> Data {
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
        guard let coordinator else {
            // M4 ships no lease coordinator; lease behaviour is M5.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        }
        let body = coordinator.handle(
            operation: operation,
            payload: frame.payload,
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

    // MARK: Helpers

    private func currentResponseVersion() -> UInt16 { negotiatedVersion }

    private func highestCommonVersion(_ clientVersions: SupportedProtocolVersions) -> UInt16? {
        let clientSet = Set(clientVersions.values)
        return helperVersions.values.filter(clientSet.contains).max()
    }

    private func success(
        _ frame: DecodedRequestFrame,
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
        _ frame: DecodedRequestFrame,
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
