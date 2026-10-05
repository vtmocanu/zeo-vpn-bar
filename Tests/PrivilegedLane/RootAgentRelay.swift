#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

/// Root reads only lane framing and production helper envelopes; gateway
/// traffic is parsed exclusively by desktop fixture/auth processes.
final class RootAgentRelay: @unchecked Sendable {
    private let lock = NSLock()
    private let descriptor: Int32
    private let router: HelperRequestRouter
    private let end = DispatchSemaphore(value: 0)
    private var connected = false
    private var terminal: AgentProgress?
    private var failed = false
    private var ended = false
    init(descriptor: Int32, router: HelperRequestRouter) { self.descriptor = descriptor; self.router = router }
    var hasConnected: Bool { lock.withLock { connected } }
    var terminalProgress: AgentProgress? { lock.withLock { terminal } }
    var hasFailed: Bool { lock.withLock { failed } }
    var hasEnded: Bool { lock.withLock { ended } }

    func start(lifetime: Duration = .seconds(180)) {
        let deadline = ContinuousClock.now.advanced(by: lifetime)
        Thread { [self] in
            defer {
                lock.withLock { ended = true }
                end.signal()
            }
            do {
                while true {
                    let message = try LaneMessage.read(from: descriptor, deadline: deadline)
                    switch message.kind {
                    case .helperRequest:
                        guard lock.withLock({ terminal == nil }) else { throw LaneMessageError.unknownKind }
                        let (reply, error) = router.handle(message.body)
                        guard error == nil, let reply else { throw LaneMessageError.ioFailure }
                        try LaneMessage(kind: .helperReply, body: reply).write(to: descriptor)
                    case .progress:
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
                            case .ready: throw LaneMessageError.unknownKind
                            }
                        }
                        if lock.withLock({ terminal != nil }) {
                            try LaneMessage.requireEnd(from: descriptor)
                            router.connectionInvalidated()
                            return
                        }
                    default: throw LaneMessageError.unknownKind
                    }
                }
            } catch {
                lock.withLock { failed = true }
                router.connectionInvalidated()
                _ = shutdown(descriptor, SHUT_RDWR)
            }
        }.start()
    }

    func finish() throws {
        guard end.wait(timeout: .now() + 5) == .success, !hasFailed else { throw LaneMessageError.ioFailure }
    }

    func invalidate() {
        router.connectionInvalidated()
        _ = shutdown(descriptor, SHUT_RDWR)
    }
}
#endif
