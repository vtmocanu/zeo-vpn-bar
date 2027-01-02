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
/// operation's introducing version, then routed: lease and lifecycle
/// operations to the coordinator seam, engine operations to the engine
/// supervisor. A router built without a supervisor answers engine operations
/// with `internalFailure`.
///
/// Each router serves one connection and carries that connection's token:
/// every engine it starts is registered to the token before `starting` is
/// answered, and `connectionInvalidated()` stops them. The coordinator gets
/// the token with every request, so a lease belongs to a connection.
public final class HelperRequestRouter: @unchecked Sendable {
    private let helperVersions: SupportedProtocolVersions
    private let healthProvider: HelperHealthProviding
    private let coordinator: PrivilegedOperationCoordinating?
    let engineSupervisor: EngineSupervisor?
    /// The connection this router serves.
    let connection: EngineConnectionToken
    let lock = NSLock()
    private(set) var negotiatedVersion = PrivilegedIPCWireContract.negotiationProtocolVersion
    /// Set once the connection is invalidated. A later start, lease or
    /// lifecycle request is refused, so no engine can outlive the connection
    /// and nothing can end up owned by a connection that is gone, by
    /// arriving after the invalidation handler ran.
    private(set) var invalidated = false
    /// `engine.startOpenVPN` (see `PendingOpenVPNStart`), all under `lock`.
    var pendingOpenVPNStart: PendingOpenVPNStart?
    var openVPNStartCount: UInt64 = 0
    /// A test seam: the check that can hang.
    let checkChannel: @Sendable (FileHandle) -> RunnerChannelEnd?

    public convenience init(
        healthProvider: HelperHealthProviding = FoundationHealthProvider(),
        coordinator: PrivilegedOperationCoordinating? = nil
    ) {
        self.init(healthProvider: healthProvider, coordinator: coordinator, engineSupervisor: nil)
    }

    init(
        healthProvider: HelperHealthProviding,
        coordinator: PrivilegedOperationCoordinating?,
        engineSupervisor: EngineSupervisor?,
        clientUID: UInt32? = nil,
        protocolVersions: [UInt16] = PrivilegedIPCWireContract.supportedProtocolVersions,
        checkChannel: @escaping @Sendable (FileHandle) -> RunnerChannelEnd? = { RunnerChannelEnd(taking: $0) }
    ) {
        self.checkChannel = checkChannel
        connection = EngineConnectionToken(uid: clientUID)
        // The helper's supported list is frozen in the wire contract and is a
        // valid non-empty ascending set, so construction cannot fail.
        self.helperVersions = (try? SupportedProtocolVersions(protocolVersions)) ?? Self.fallbackVersions
        self.healthProvider = healthProvider
        self.coordinator = coordinator
        self.engineSupervisor = engineSupervisor
    }

    /// Stops every engine this router's connection started, gives up what the
    /// connection owned, and refuses any later start, lease or lifecycle
    /// request. Called when the connection is invalidated; never waits
    /// and may be called again. A start in progress holds the router lock
    /// until its engine is registered, so it is either refused here or
    /// stopped below.
    public func connectionInvalidated() {
        lock.withLock {
            invalidated = true
            cancelOpenVPNStart(.internalFailure)
        }
        engineSupervisor?.stopEngines(startedBy: connection)
        // After the flag: a request in progress held the router lock, so its
        // ownership is recorded by now and cleared here.
        coordinator?.connectionEnded(connection)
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
            let requestID = frame.requestID
            let protocolVersion = frame.protocolVersion
            return (startEngine(frame.takeRequest(), requestID: requestID, protocolVersion: protocolVersion), nil)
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
    struct FrameHeader: Sendable {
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
                 .engineStart, .engineStartOpenVPN, .engineStatus, .engineStop, .engineReconnect, .engineInternet,
                 .dnsApproval, .dnsApprove, .dnsWithdraw:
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
        // Its flavour of the protocol, and so of its answer, may be over.
        cancelOpenVPNStart(.conflict)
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
        if let refusal = gate(frame, operation: operation) {
            return refusal
        }

        let payload: JSONValue
        switch disposition {
        case .refused(let code):
            return failure(frame, operation: operation, version: negotiatedVersion, code: code)
        case .dispatch(let decoded):
            payload = decoded
        }

        switch operation {
        case .engineStart:
            // A decoded engine.start never arrives as a generic payload.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .invalidRequest)
        case .engineStartOpenVPN:
            // It needs the method that carries a descriptor.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .invalidRequest)
        case .engineStatus:
            return engineStatus(frame, payload)
        case .engineStop:
            return engineStop(frame, payload)
        case .engineReconnect:
            return engineReconnect(frame, payload)
        case .engineInternet:
            return engineInternet(frame, payload)
        case .dnsApproval, .dnsApprove, .dnsWithdraw:
            return dnsRequest(frame, operation: operation, payload)
        default:
            break
        }
        guard !invalidated, let coordinator else {
            // The connection is gone, or a router built without a coordinator,
            // which cannot service leases.
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        }
        let body = coordinator.handle(
            operation: operation,
            payload: payload,
            requestID: frame.requestID,
            negotiatedVersion: negotiatedVersion,
            connection: connection
        )
        return WireEnvelopeCodec.encodeResponseFrame(
            requestID: frame.requestID,
            protocolVersion: negotiatedVersion,
            operation: operation,
            body: body
        )
    }

    /// Negotiation, then the frame's version, then the operation's
    /// introducing version. Nil when the frame passes.
    func gate(_ frame: FrameHeader, operation: PrivilegedIPCOperation) -> Data? {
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
        guard operation.isAvailable(in: negotiatedVersion) else {
            // Byte-identical to an older helper's answer to an unknown token.
            return failure(frame, operation: .error, version: negotiatedVersion, code: .unknownOperation)
        }
        return nil
    }

    // MARK: Engine operations

    /// A decoded `engine.start`: the same gate as every lease operation, then
    /// the supervisor, which registers the engine to this connection before
    /// answering `starting` and never waits. A refused request is dropped,
    /// and so wiped, here. Internal so tests can reach it before a decoded
    /// frame can.
    func startEngine(_ request: consuming EngineStartRequest, requestID: RequestID, protocolVersion: UInt16) -> Data {
        let frame = FrameHeader(requestID: requestID, protocolVersion: protocolVersion, operation: .known(.engineStart))
        lock.lock()
        defer { lock.unlock() }
        if let refusal = gate(frame, operation: .engineStart) {
            return refusal
        }
        guard !invalidated, let engineSupervisor else {
            return failure(frame, operation: .engineStart, version: negotiatedVersion, code: .internalFailure)
        }
        let routeSlice = PrivilegedIPCWireContract.isRouteSlice(negotiatedVersion)
        switch engineSupervisor.start(request, connection: connection, routeSlice: routeSlice) {
        case .success(let result):
            return success(frame, operation: .engineStart, version: negotiatedVersion, result: PayloadEncoders.engineStartResultPayload(result))
        case .failure(let code):
            return failure(frame, operation: .engineStart, version: negotiatedVersion, code: code)
        }
    }

    private func engineStatus(_ frame: FrameHeader, _ payload: JSONValue) -> Data {
        let request: EngineStatusRequest
        do {
            request = try RequestPayloadDecoders.decodeEngineStatus(payload)
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .engineStatus, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: .engineStatus, version: negotiatedVersion, code: .invalidRequest)
        }
        guard let engineSupervisor else {
            return failure(frame, operation: .engineStatus, version: negotiatedVersion, code: .internalFailure)
        }
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        let routeSliceSession = PrivilegedIPCWireContract.isRouteSlice(negotiatedVersion)
        let answer = request.withCapabilityBytes {
            engineSupervisor.status(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: $0,
                                    routeSliceSession: routeSliceSession)
        }
        switch answer {
        case .success(let result):
            return success(frame, operation: .engineStatus, version: negotiatedVersion,
                           result: PayloadEncoders.engineStatusResultPayload(
                               result, routeSlice: routeSliceSession, openVPN: PrivilegedIPCWireContract.hasOpenVPN(negotiatedVersion)))
        case .failure(let code):
            return failure(frame, operation: .engineStatus, version: negotiatedVersion, code: code)
        }
    }

    private func engineStop(_ frame: FrameHeader, _ payload: JSONValue) -> Data {
        let request: EngineStopRequest
        do {
            request = try RequestPayloadDecoders.decodeEngineStop(payload)
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .engineStop, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: .engineStop, version: negotiatedVersion, code: .invalidRequest)
        }
        guard let engineSupervisor else {
            return failure(frame, operation: .engineStop, version: negotiatedVersion, code: .internalFailure)
        }
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        // An OpenVPN start whose descriptor is still being checked has no
        // engine yet. With the right capability the stop ends it here.
        if let pending = pendingOpenVPNStart, pending.leaseID == leaseID, pending.attemptID == attemptID,
           request.withCapabilityBytes({ engineSupervisor.holdsLease(profileID: profileID, leaseID: leaseID, capability: $0) }),
           let result = try? EngineStopResult(engineState: .exited) {
            cancelOpenVPNStart(.conflict)
            return success(frame, operation: .engineStop, version: negotiatedVersion, result: PayloadEncoders.engineStopResultPayload(result))
        }
        let answer = request.withCapabilityBytes {
            engineSupervisor.stop(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: $0)
        }
        switch answer {
        case .success(let result):
            return success(frame, operation: .engineStop, version: negotiatedVersion, result: PayloadEncoders.engineStopResultPayload(result))
        case .failure(let code):
            return failure(frame, operation: .engineStop, version: negotiatedVersion, code: code)
        }
    }

    private func engineReconnect(_ frame: FrameHeader, _ payload: JSONValue) -> Data {
        let request: EngineReconnectRequest
        do {
            request = try RequestPayloadDecoders.decodeEngineReconnect(payload)
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .engineReconnect, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: .engineReconnect, version: negotiatedVersion, code: .invalidRequest)
        }
        guard let engineSupervisor else {
            return failure(frame, operation: .engineReconnect, version: negotiatedVersion, code: .internalFailure)
        }
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        let answer = request.withCapabilityBytes {
            engineSupervisor.reconnect(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: $0)
        }
        switch answer {
        case .success(let result):
            return success(frame, operation: .engineReconnect, version: negotiatedVersion,
                           result: PayloadEncoders.engineReconnectResultPayload(result))
        case .failure(let code):
            return failure(frame, operation: .engineReconnect, version: negotiatedVersion, code: code)
        }
    }

    /// Internet through one VPN (PRD #5, M2b) is not offered by any build yet:
    /// a well-formed request is refused before anything is looked at.
    private func engineInternet(_ frame: FrameHeader, _ payload: JSONValue) -> Data {
        do {
            _ = try RequestPayloadDecoders.decodeEngineInternet(payload)
        } catch let error as CodecSemanticError {
            return failure(frame, operation: .engineInternet, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: .engineInternet, version: negotiatedVersion, code: .invalidRequest)
        }
        return success(frame, operation: .engineInternet, version: negotiatedVersion,
                       result: PayloadEncoders.engineInternetResultPayload(.refused(.notOffered)))
    }

    /// The three requests about the user's approval of names. Which user is
    /// the connection's own fact, never the request's.
    private func dnsRequest(_ frame: FrameHeader, operation: PrivilegedIPCOperation, _ payload: JSONValue) -> Data {
        guard !invalidated, let engineSupervisor else {
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        }
        let answer: EngineServiceAnswer<JSONValue>
        do {
            switch operation {
            case .dnsApprove:
                let request = try RequestPayloadDecoders.decodeDNSApprove(payload)
                let (profileID, leaseID, attemptID, digest) = (request.profileID, request.leaseID, request.attemptID, request.digest)
                answer = request.withCapabilityBytes {
                    engineSupervisor.approveDNS(profileID: profileID, leaseID: leaseID, attemptID: attemptID, digest: digest,
                                                capability: $0, connection: connection)
                }.map(PayloadEncoders.dnsApproveResultPayload)
            case .dnsApproval:
                answer = engineSupervisor.dnsApproval(profileID: try RequestPayloadDecoders.decodeDNSApproval(payload).profileID, connection: connection)
                    .map { PayloadEncoders.dnsApprovalResultPayload(PrivilegedIPCWireContract.hasOpenVPN(negotiatedVersion) ? $0 : $0.pinsOnly) }
            default:
                answer = engineSupervisor.withdrawDNS(profileID: try RequestPayloadDecoders.decodeDNSWithdraw(payload).profileID, connection: connection)
                    .map(PayloadEncoders.dnsWithdrawResultPayload)
            }
        } catch let error as CodecSemanticError {
            return failure(frame, operation: operation, version: negotiatedVersion, code: error.code)
        } catch {
            return failure(frame, operation: operation, version: negotiatedVersion, code: .invalidRequest)
        }
        switch answer {
        case .success(let result): return success(frame, operation: operation, version: negotiatedVersion, result: result)
        case .failure(let code): return failure(frame, operation: operation, version: negotiatedVersion, code: code)
        }
    }

    /// The payload to decode, or the code decode already decided.
    private static func payload(_ disposition: Disposition) throws -> JSONValue {
        switch disposition {
        case .dispatch(let payload):
            return payload
        case .refused(let code):
            throw CodecSemanticError(code)
        }
    }

    // MARK: Helpers

    private func currentResponseVersion() -> UInt16 { negotiatedVersion }

    private func highestCommonVersion(_ clientVersions: SupportedProtocolVersions) -> UInt16? {
        let clientSet = Set(clientVersions.values)
        return helperVersions.values.filter(clientSet.contains).max()
    }

    func success(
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

    func failure(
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
