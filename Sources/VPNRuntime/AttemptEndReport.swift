import VPNCore

/// Receives one report per ended attempt, after that attempt's final state.
public typealias RuntimeAttemptEndObserver = @Sendable (ProfileID, AttemptEndReport) -> Void

/// What is known about one attempt after it ended. Terminal states carry no
/// attempt identity and a lease release can return unconfirmed, so a decision
/// to start another attempt is made from this report, never from
/// `disconnected` or `failed` alone.
///
/// It follows the attempt's final state. A missing report means the outcome
/// is unknown.
public struct AttemptEndReport: Equatable, Sendable {
    public enum Cleanup: Equatable, Sendable {
        /// No lease, outstanding create or unresolved intent is left.
        case confirmed
        /// Something may still be held, or could not be checked.
        case unconfirmed
    }

    public let attemptID: AttemptID
    /// Nil when the attempt ended without a failure.
    public let cause: RuntimeFailureCause?
    /// How long the attempt was connected, measured when it ended and not when
    /// its teardown or this report did. Nil when it never connected.
    public let connectedFor: Duration?
    public let cleanup: Cleanup

    public init(attemptID: AttemptID, cause: RuntimeFailureCause?, connectedFor: Duration?, cleanup: Cleanup) {
        self.attemptID = attemptID
        self.cause = cause
        self.connectedFor = connectedFor
        self.cleanup = cleanup
    }

    public var reachedConnected: Bool { connectedFor != nil }
}
