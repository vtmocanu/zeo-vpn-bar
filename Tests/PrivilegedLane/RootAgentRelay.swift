#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedIPC
@testable import ZeoVPNHelperCore

/// Root reads only lane framing and production helper envelopes; gateway
/// traffic is parsed exclusively by desktop fixture/auth processes.
final class RootAgentRelay: @unchecked Sendable {
    private let lock = NSLock()
    private let descriptor: Int32
    private let handle: @Sendable (Data) -> (Data?, Error?)
    private let invalidateConnection: @Sendable () -> Void
    private let observeReply: @Sendable (Data) throws -> Void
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
         observeReply: @escaping @Sendable (Data) throws -> Void = { _ in }) {
        self.descriptor = descriptor
        self.live = live; self.observeReply = observeReply
        handle = { router.handle($0) }
        invalidateConnection = { router.connectionInvalidated() }
    }
    init(descriptor: Int32, driver: RootDriverConnection, observeReply: @escaping @Sendable (Data) throws -> Void = { _ in }) {
        self.descriptor = descriptor
        live = false; self.observeReply = observeReply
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
                        let (reply, error) = handle(message.body)
                        if let error { throw error }
                        guard let reply else { throw LaneMessageError.ioFailure }
                        stage = "observe-reply"
                        try observeReply(reply)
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
