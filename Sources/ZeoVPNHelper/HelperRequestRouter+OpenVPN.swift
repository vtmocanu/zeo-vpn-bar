import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore

/// `engine.startOpenVPN`, the one request that comes with a descriptor.
///
/// Checking a descriptor can wait without end, so a worker does it with no lock
/// held, and every other request of the connection goes on. Until the check is
/// done the start is pending. It leaves that state once, under the router lock:
/// admitted in the same step that registers the engine, or cancelled by the
/// time limit, a stop for its attempt, a new negotiation or the end of the
/// connection. Whoever takes it out of that state gives the one reply, and the
/// lease capability is wiped then, also while the check still hangs.
struct PendingOpenVPNStart {
    /// How long a check may take.
    static let limit = Duration.seconds(2)

    let id: UInt64
    let leaseID: LeaseID
    let attemptID: AttemptID
    let deadline: ContinuousClock.Instant
    /// The only reference to it.
    let request: OpenVPNRequestHandoff
    let frame: HelperRequestRouter.FrameHeader
    let reply: HelperRequestRouter.ChannelReply
}

/// Holds the request of a pending start. Dropping it wipes the lease
/// capability.
final class OpenVPNRequestHandoff: @unchecked Sendable {
    private let lock = NSLock()
    private var request: EngineStartOpenVPNRequest?

    init(_ request: consuming EngineStartOpenVPNRequest) { self.request = .some(request) }

    func take() -> EngineStartOpenVPNRequest? {
        lock.lock()
        defer { lock.unlock() }
        return request.take()
    }
}

extension HelperRequestRouter {
    typealias ChannelReply = @Sendable (Data?, NSError?) -> Void

    /// The boundary of the method that carries a descriptor. Returns at once
    /// and calls `reply` exactly once, with exactly one non-nil value. It takes
    /// no other request, as ``handle(_:)`` does not take this one.
    public func handle(_ data: Data, channel: FileHandle, reply: @escaping @Sendable (Data?, NSError?) -> Void) {
        let result = WireEnvelopeCodec.decodeRequest(data)
        let frame: FrameHeader
        var payload: JSONValue?
        switch consume result {
        case .transportError(let code):
            reply(nil, code.error)
            return
        case .generic(let decoded):
            frame = FrameHeader(requestID: decoded.requestID, protocolVersion: decoded.protocolVersion, operation: decoded.operation)
            payload = decoded.payload
        case .engineStart(let decoded):
            frame = FrameHeader(
                requestID: decoded.requestID, protocolVersion: decoded.protocolVersion, operation: .known(.engineStart))
        case .refused(let refused):
            frame = FrameHeader(requestID: refused.requestID, protocolVersion: refused.protocolVersion, operation: refused.operation)
        }
        if let refusal = lock.withLock({ registerOpenVPNStart(frame, payload, channel: channel, reply: reply) }) {
            reply(refusal, nil)
        }
    }

    /// Registers a pending start and hands its check to a worker, or returns
    /// the refusal. Under the router lock.
    private func registerOpenVPNStart(
        _ frame: FrameHeader, _ payload: JSONValue?, channel: FileHandle, reply: @escaping ChannelReply
    ) -> Data? {
        guard case .known(let operation) = frame.operation else {
            return failure(frame, operation: .error, version: negotiatedVersion, code: .unknownOperation)
        }
        if let refusal = gate(frame, operation: operation) { return refusal }
        guard operation == .engineStartOpenVPN, let payload else {
            return failure(frame, operation: operation, version: negotiatedVersion, code: .invalidRequest)
        }
        guard !invalidated, let engineSupervisor else {
            return failure(frame, operation: operation, version: negotiatedVersion, code: .internalFailure)
        }
        let request: EngineStartOpenVPNRequest
        do {
            request = try RequestPayloadDecoders.decodeEngineStartOpenVPN(payload)
        } catch {
            let code = (error as? CodecSemanticError)?.code ?? .invalidRequest
            return failure(frame, operation: operation, version: negotiatedVersion, code: code)
        }
        // One check at a time in the whole helper, also while the check of a
        // start that was cancelled still hangs.
        guard engineSupervisor.claimChannelCheck() else {
            return failure(frame, operation: operation, version: negotiatedVersion, code: .conflict)
        }
        openVPNStartCount += 1
        let id = openVPNStartCount, environment = engineSupervisor.environment
        pendingOpenVPNStart = PendingOpenVPNStart(
            id: id, leaseID: request.leaseID, attemptID: request.attemptID,
            deadline: environment.now().advanced(by: PendingOpenVPNStart.limit), request: OpenVPNRequestHandoff(request),
            frame: frame, reply: reply)
        environment.scheduler.run(after: PendingOpenVPNStart.limit) { [self] in
            lock.withLock {
                if pendingOpenVPNStart?.id == id { cancelOpenVPNStart(.internalFailure) }
            }
        }
        environment.scheduler.run { [self] in
            finishOpenVPNStart(id, checkChannel(channel), supervisor: engineSupervisor)
        }
        return nil
    }

    /// The worker's last step. The engine owns `end` only when it is admitted.
    private func finishOpenVPNStart(_ id: UInt64, _ end: RunnerChannelEnd?, supervisor: EngineSupervisor) {
        let (answer, reply, admitted): (Data?, ChannelReply?, Bool) = lock.withLock {
            guard let pending = pendingOpenVPNStart, pending.id == id else { return (nil, nil, false) }
            pendingOpenVPNStart = nil
            func refusal(_ code: PrivilegedIPCErrorCode) -> (Data?, ChannelReply?, Bool) {
                (failure(pending.frame, operation: .engineStartOpenVPN, version: negotiatedVersion, code: code), pending.reply, false)
            }
            guard supervisor.environment.now() < pending.deadline else { return refusal(.internalFailure) }
            guard let end else { return refusal(.invalidArgument) }
            guard let request = pending.request.take() else { return refusal(.internalFailure) }
            switch supervisor.startOpenVPN(request, channel: end, connection: connection, before: pending.deadline) {
            case .success(let result):
                let payload = PayloadEncoders.engineStartOpenVPNResultPayload(result)
                return (success(pending.frame, operation: .engineStartOpenVPN, version: negotiatedVersion, result: payload), pending.reply, true)
            case .failure(let code):
                return refusal(code)
            }
        }
        if !admitted { end?.close() }
        // Not before: the next start takes the place of the pending one.
        supervisor.releaseChannelCheck()
        reply?(answer, nil)
    }

    /// Ends the pending start and refuses it with `code`. Under the router
    /// lock, so the reply goes out on a thread of its own. The worker closes
    /// the descriptor when it is done; nobody closes it from outside.
    func cancelOpenVPNStart(_ code: PrivilegedIPCErrorCode) {
        guard let pending = pendingOpenVPNStart, let engineSupervisor else { return }
        pendingOpenVPNStart = nil
        let answer = failure(pending.frame, operation: .engineStartOpenVPN, version: negotiatedVersion, code: code)
        // Only the reply: the pending start owns the lease capability.
        let reply = pending.reply
        engineSupervisor.environment.scheduler.run { reply(answer, nil) }
    }
}
