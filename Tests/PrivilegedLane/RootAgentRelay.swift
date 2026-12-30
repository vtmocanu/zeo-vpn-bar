#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore
@testable import ZeoVPNHelperCore

/// One helper exchange as the relay forwarded it, typed: the operation and
/// request ID, the lease and attempt an `engine.status` names, and the
/// lane's CLOCK_MONOTONIC_RAW microseconds when the request was handed to
/// the helper and when its reply came back. Never request bytes or the
/// capability; the reply is the helper's own result envelope.
struct RelayExchange {
    /// Nil for an operation the codec does not know.
    let operation: PrivilegedIPCOperation?
    let requestID: RequestID
    let leaseID: LeaseID?
    let attemptID: AttemptID?
    let forwardedAt: Int64
    let repliedAt: Int64
    let reply: Data

    static func now() -> Int64 { Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000) }

    /// The typed fields of a request; the decoded status request, with its
    /// capability, goes out of scope here.
    static func identify(_ request: Data) -> (PrivilegedIPCOperation?, RequestID, LeaseID?, AttemptID?)? {
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request) else { return nil }
        guard case .known(let operation) = frame.operation else { return (nil, frame.requestID, nil, nil) }
        guard operation == .engineStatus else { return (operation, frame.requestID, nil, nil) }
        guard let status = try? RequestPayloadDecoders.decodeEngineStatus(frame.payload) else { return nil }
        return (operation, frame.requestID, status.leaseID, status.attemptID)
    }

    /// A status request yields its operation, request ID, lease and attempt;
    /// another operation only its operation and request ID; a malformed
    /// status payload or a non-envelope is refused.
    static func selfTest() throws {
        let requestID = RequestID(rawValue: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")!
        let leaseID = LeaseID(rawValue: "cccccccc-cccc-4ccc-8ccc-cccccccccccc")!
        let attemptID = AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!
        let status = EngineStatusRequest(profileID: ProfileID(rawValue: "00000000-0000-4000-8000-000000000009")!,
            leaseID: leaseID, capability: try LeaseCapability(copying: [UInt8](repeating: 7, count: LeaseCapability.byteCount)),
            attemptID: attemptID)
        let frame = try WireEnvelopeCodec.encodeEngineStatusRequest(requestID: requestID, protocolVersion: 2, request: status)
        let bytes = frame.withUnsafeBytes { Data($0) }
        guard let typed = identify(bytes), typed.0 == .engineStatus, typed.1 == requestID, typed.2 == leaseID,
              typed.3 == attemptID else { throw LaneMessageError.ioFailure }
        let query = WireEnvelopeCodec.encodeRequestFrame(requestID: requestID, protocolVersion: 2, operation: .leaseQuery,
                                                         payload: .object([:]))
        guard let other = identify(query), other.0 == .leaseQuery, other.2 == nil, other.3 == nil else {
            throw LaneMessageError.ioFailure
        }
        let malformed = WireEnvelopeCodec.encodeRequestFrame(requestID: requestID, protocolVersion: 2, operation: .engineStatus,
                                                             payload: .object([:]))
        guard identify(malformed) == nil, identify(Data("not a frame".utf8)) == nil else { throw LaneMessageError.ioFailure }
    }
}

/// Root reads only lane framing and production helper envelopes; gateway
/// traffic is parsed exclusively by desktop fixture/auth processes.
final class RootAgentRelay: @unchecked Sendable {
    private let lock = NSLock()
    private let descriptor: Int32
    private let handle: @Sendable (Data) -> (Data?, Error?)
    private let invalidateConnection: @Sendable () -> Void
    private let observeReply: @Sendable (Data) throws -> Void
    private let observeExchange: (@Sendable (RelayExchange) throws -> Void)?
    private let live: Bool
    private let end = DispatchSemaphore(value: 0)
    private var connected = false
    private var terminal: AgentProgress?
    private var failed = false
    private var protocolFailed = false
    private var ended = false
    private var reconnecting = false
    private var reconnected = false
    private var certificateReason: EngineExitReason?
    private var failureCause: String?
    private var protocolFailure: String?
    private var agentFailure: String?
    private var liveReports: [String: LiveSlotReport] = [:]
    init(descriptor: Int32, router: HelperRequestRouter, live: Bool = false,
         observeReply: @escaping @Sendable (Data) throws -> Void = { _ in },
         observeExchange: (@Sendable (RelayExchange) throws -> Void)? = nil) {
        self.descriptor = descriptor
        self.live = live; self.observeReply = observeReply; self.observeExchange = observeExchange
        handle = { router.handle($0) }
        invalidateConnection = { router.connectionInvalidated() }
    }
    init(descriptor: Int32, driver: RootDriverConnection, observeReply: @escaping @Sendable (Data) throws -> Void = { _ in },
         observeExchange: (@Sendable (RelayExchange) throws -> Void)? = nil) {
        self.descriptor = descriptor
        live = false; self.observeReply = observeReply; self.observeExchange = observeExchange
        handle = { data in
            do { return (try driver.request(data), nil) }
            catch { return (nil, error) }
        }
        invalidateConnection = { driver.invalidate() }
    }
    var hasConnected: Bool { lock.withLock { connected } }
    var terminalProgress: AgentProgress? { lock.withLock { terminal } }
    var hasFailed: Bool { lock.withLock { failed } }
    var hasEnded: Bool { lock.withLock { ended } }
    var isReconnecting: Bool { lock.withLock { reconnecting } }
    var hasReconnected: Bool { lock.withLock { reconnected } }
    var certificateExitReason: EngineExitReason? { lock.withLock { certificateReason } }
    /// A fixed case name from `LaneFailureCause`, set when the agent's attempt failed.
    var runtimeFailureCause: String? { lock.withLock { failureCause } }
    /// Fixed identifiers summarising the relay for a failure report.
    var stateLabel: String {
        lock.withLock {
            [connected ? "connected" : "not-connected", reconnecting ? "reconnecting" : nil, reconnected ? "reconnected" : nil,
             "terminal-" + (terminal?.rawValue ?? "none"), protocolFailed ? "protocol-failed" : nil,
             protocolFailure.map { "at-" + $0 }, agentFailure.map { "agent-" + $0 },
             "cause-" + (failureCause ?? "none")].compactMap { $0 }.joined(separator: ",")
        }
    }
    var reports: [LiveSlotReport] { lock.withLock { liveReports.values.sorted { $0.slot < $1.slot } } }

    func start(lifetime: Duration = .seconds(180)) {
        let deadline = ContinuousClock.now.advanced(by: lifetime)
        Thread { [self] in
            defer {
                lock.withLock { ended = true }
                end.signal()
            }
            // Fixed stage names locate a protocol failure for the report.
            var stage = "read"
            do {
                while true {
                    stage = "read"
                    let message = try LaneMessage.read(from: descriptor, deadline: deadline)
                    stage = "message"
                    switch message.kind {
                    case .helperRequest:
                        guard lock.withLock({ terminal == nil }) else { throw LaneMessageError.unknownKind }
                        stage = "helper-handle"
                        // Identify before forwarding: only an exchange the
                        // relay could type is timed.
                        let identity = observeExchange == nil ? nil : RelayExchange.identify(message.body)
                        if observeExchange != nil, identity == nil { throw LaneMessageError.malformedHeader }
                        let forwardedAt = RelayExchange.now()
                        let (reply, error) = handle(message.body)
                        let repliedAt = RelayExchange.now()
                        if let error { throw error }
                        guard let reply else { throw LaneMessageError.ioFailure }
                        stage = "observe-reply"
                        try observeReply(reply)
                        if let observeExchange, let (operation, requestID, leaseID, attemptID) = identity {
                            try observeExchange(RelayExchange(operation: operation, requestID: requestID, leaseID: leaseID,
                                attemptID: attemptID, forwardedAt: forwardedAt, repliedAt: repliedAt, reply: reply))
                        }
                        stage = "reply-write"
                        try LaneMessage(kind: .helperReply, body: reply).write(to: descriptor)
                    case .setup:
                        stage = "live-report"
                        guard live else { throw LaneMessageError.unknownKind }
                        let report = try LiveSlotReport.decode(message.body)
                        try lock.withLock {
                            guard terminal == nil, liveReports[report.slot] == nil else { throw LaneMessageError.unknownKind }
                            liveReports[report.slot] = report
                        }
                    case .progress:
                        stage = "progress"
                        if message.body.starts(with: Data(LaneAgentFailure.prefix.utf8)) {
                            let label = try LaneAgentFailure.decode(message.body)
                            try lock.withLock {
                                guard terminal == nil, agentFailure == nil else { throw LaneMessageError.unknownKind }
                                agentFailure = label
                            }
                            continue
                        }
                        if message.body.starts(with: Data(LaneFailureCause.prefix.utf8)) {
                            let cause = try LaneFailureCause.decode(message.body)
                            try lock.withLock {
                                guard terminal == nil, failureCause == nil else { throw LaneMessageError.unknownKind }
                                failureCause = cause
                            }
                            continue
                        }
                        if message.body.starts(with: Data("certificate-outcome:".utf8)) {
                            let outcome = try LaneCertificateOutcome.decode(message.body)
                            try lock.withLock {
                                guard !connected, terminal == nil, certificateReason == nil else { throw LaneMessageError.unknownKind }
                                certificateReason = outcome.reason
                            }
                            continue
                        }
                        guard let progress = AgentProgress(rawValue: String(decoding: message.body, as: UTF8.self)), progress != .ready else {
                            throw LaneMessageError.unknownKind
                        }
                        try lock.withLock {
                            guard terminal == nil else { throw LaneMessageError.unknownKind }
                            switch progress {
                            case .connected:
                                guard !connected else { throw LaneMessageError.unknownKind }
                                connected = true
                            case .disconnected:
                                guard connected else { throw LaneMessageError.unknownKind }
                                terminal = progress
                            case .cancelled: terminal = progress
                            case .failed: terminal = progress; failed = true
                            case .reconnecting:
                                guard connected, !reconnecting, !reconnected else { throw LaneMessageError.unknownKind }
                                reconnecting = true
                            case .reconnected:
                                guard connected, reconnecting, !reconnected else { throw LaneMessageError.unknownKind }
                                reconnecting = false
                                reconnected = true
                            case .certificateRejected:
                                guard !connected, certificateReason != nil else { throw LaneMessageError.unknownKind }
                                terminal = progress
                            case .ready: throw LaneMessageError.unknownKind
                            }
                        }
                        if lock.withLock({ terminal != nil }) {
                            try LaneMessage.requireEnd(from: descriptor)
                            invalidateConnection()
                            return
                        }
                    default: throw LaneMessageError.unknownKind
                    }
                }
            } catch {
                let label = stage + "-" + laneFailureLabel(error)
                lock.withLock { failed = true; protocolFailed = true; protocolFailure = label }
                invalidateConnection()
                _ = shutdown(descriptor, SHUT_RDWR)
            }
        }.start()
    }

    func finish(expectedAgentFailure: Bool = false) throws {
        guard end.wait(timeout: .now() + 5) == .success,
              lock.withLock({ !protocolFailed && (!failed || expectedAgentFailure && terminal == .failed) }) else {
            throw LaneMessageError.ioFailure
        }
    }

    func invalidate() {
        invalidateConnection()
        _ = shutdown(descriptor, SHUT_RDWR)
    }
}
#endif
