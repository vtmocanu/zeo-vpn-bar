#if DEBUG
import Foundation
import VPNRuntime

/// The runtime observer reports ordered detail transitions rather than
/// sampling lifecycle state, which remains connected during a reconnect.
final class AgentReconnectObservation: @unchecked Sendable {
    private let lock = NSLock()
    private let transport: LaneAgentTransport
    private var reconnecting = false
    private var completed = false
    private var failed = false
    init(transport: LaneAgentTransport) { self.transport = transport }
    var hasFailed: Bool { lock.withLock { failed } }
    func observe(_ details: RuntimeConnectionDetails) {
        lock.withLock {
            guard !failed, !completed else { return }
            do {
                if details.isReconnecting, !reconnecting {
                    reconnecting = true
                    try transport.progress(.reconnecting)
                } else if reconnecting, !details.isReconnecting, details.metadata != nil {
                    completed = true
                    try transport.progress(.reconnected)
                }
            } catch { failed = true }
        }
    }
}
#endif
