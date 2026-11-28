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

    public static let empty = RuntimeConnectionDetails(attemptID: nil)

    init(attemptID: AttemptID?) { self.attemptID = attemptID }
}

/// Runs in the profile runtime; observers enqueue rather than block its actor.
public typealias RuntimeDetailsObserver = @Sendable (ProfileID, RuntimeConnectionDetails) -> Void
