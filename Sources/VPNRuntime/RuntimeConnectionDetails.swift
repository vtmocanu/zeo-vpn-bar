import PrivilegedIPC
import VPNCore

/// Validated, secret-free details of the current attempt, separate from its
/// lifecycle state. Gateway text is still sanitized by the display layer.
public struct RuntimeConnectionDetails: Equatable, Sendable {
    public internal(set) var attemptID: AttemptID?
    public internal(set) var interfaceName: TunnelInterfaceName?
    public internal(set) var metadata: EngineNetworkMetadata?
    public internal(set) var isReconnecting = false
    public internal(set) var diagnostics: [EngineDiagnosticLine] = []
    /// The same diagnostics split by producer, for `logs --follow`.
    public internal(set) var diagnosticSources = EngineDiagnostics.empty
    #if ZEOVPN_ROUTE_SLICE
    /// The current attempt's latest route report (route-only slice).
    public internal(set) var network: EngineNetworkReport?
    /// What the last ended attempt's route plan did. It is kept after the
    /// attempt's own details are cleared, until a new attempt begins.
    public internal(set) var endedNetwork: EndedNetworkSummary?
    #endif

    public static let empty = RuntimeConnectionDetails(attemptID: nil)

    init(attemptID: AttemptID?) { self.attemptID = attemptID }
}

#if ZEOVPN_ROUTE_SLICE
/// The route facts of an ended route-slice attempt. `report` is nil when no
/// report was observed (for example, the attempt ended before its first
/// status); nothing is then inferred, not even a zero count.
public struct EndedNetworkSummary: Equatable, Sendable {
    public let attemptID: AttemptID
    public let report: EngineNetworkReport?
    /// True only once the attempt's helper lease was confirmed removed, which
    /// the helper refuses while it still holds protection routes.
    public internal(set) var cleanupConfirmed: Bool
}
#endif

/// Runs in the profile runtime; observers enqueue rather than block its actor.
public typealias RuntimeDetailsObserver = @Sendable (ProfileID, RuntimeConnectionDetails) -> Void
