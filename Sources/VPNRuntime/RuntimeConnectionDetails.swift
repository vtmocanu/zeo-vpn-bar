import PrivilegedIPC
import VPNCore

/// Validated, secret-free details of the current attempt, separate from its
/// lifecycle state. Gateway text is still sanitized by the display layer.
public struct RuntimeConnectionDetails: Equatable, Sendable {
    public internal(set) var attemptID: AttemptID?
    public internal(set) var interfaceName: TunnelInterfaceName?
    public internal(set) var metadata: EngineNetworkMetadata?
    public internal(set) var isReconnecting = false
    /// Set before the attempt asks for credentials, and kept until it ends.
    public internal(set) var credentialPrompt: CredentialPromptContext?
    /// The fields of that question. The profile's own can change under it.
    public internal(set) var promptedSlots: [CredentialSlotDescriptor] = []
    public internal(set) var diagnostics: [EngineDiagnosticLine] = []
    /// The same diagnostics split by producer, for `logs --follow`.
    public internal(set) var diagnosticSources = EngineDiagnostics.empty
    #if ZEOVPN_ROUTE_SLICE
    /// The current attempt's latest route report (route-only slice).
    public internal(set) var network: EngineNetworkReport?
    /// The latest yes that `network` is newer than. An older report says
    /// nothing about how the names of that yes start.
    public internal(set) var namesAnswer: NamesAnswerID?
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

/// What a credential question has to say. It comes from the attempt that asks,
/// not from the saved profile, which can have changed since.
public struct CredentialPromptContext: Equatable, Sendable {
    /// Why a saved value was not used for this attempt.
    public enum Reason: Equatable, Sendable {
        case savedForOtherServer
        case savedWithoutServer
    }

    public let backend: VPNBackend
    /// All servers of the attempt, in the profile's order.
    public let endpoints: [VPNEndpoint]
    /// A slot without an entry had nothing saved, or is asked for on request.
    public let reasons: [CredentialSlotID: Reason]

    public init(backend: VPNBackend = .openConnect, endpoints: [VPNEndpoint], reasons: [CredentialSlotID: Reason]) {
        self.backend = backend
        self.endpoints = endpoints
        self.reasons = reasons
    }
}

/// Runs in the profile runtime; observers enqueue rather than block its actor.
public typealias RuntimeDetailsObserver = @Sendable (ProfileID, RuntimeConnectionDetails) -> Void
