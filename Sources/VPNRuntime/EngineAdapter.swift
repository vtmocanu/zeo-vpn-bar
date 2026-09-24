import VPNCore

/// What an engine reported for one attempt. Fixed codes only: no engine text,
/// no secrets, and no profile fields, so an event cannot be routed by content.
public enum EngineEventKind: Equatable, Sendable {
    case authenticationChallenge
    case authenticated
    case authenticationRejected
    case connected
    case exited(status: Int32?)
}

/// One engine event, tagged with the attempt that produced it. The runtime
/// consumes only its own session's stream and still ignores any event whose
/// attempt is not current.
public struct EngineEvent: Equatable, Sendable {
    public let attemptID: AttemptID
    public let kind: EngineEventKind

    public init(attemptID: AttemptID, kind: EngineEventKind) {
        self.attemptID = attemptID
        self.kind = kind
    }
}

/// One running engine attempt.
public protocol EngineSession: AnyObject, Sendable {
    /// Events for this attempt. The runtime consumes the stream with one task per
    /// attempt and stops consuming when the attempt ends.
    var events: AsyncStream<EngineEvent> { get }

    /// Starts the engine with this attempt's credentials. The view is borrowed
    /// for the duration of the call only.
    func start(credentials: borrowing AttemptCredentials) async

    /// Stops the engine. The runtime bounds the wait with the disconnect timeout.
    func stop() async
}

/// A VPN engine backend. Production foundation builds install none; the
/// deterministic fake lives only in the test target.
public protocol EngineAdapter: Sendable {
    var backend: VPNBackend { get }

    /// The runtime-only slots this engine needs for `profile`.
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor]

    func makeSession(profile: VPNProfile, attemptID: AttemptID) -> any EngineSession
}

/// Whether a profile's backend has an installed adapter.
public enum EngineAvailability: Equatable, Sendable {
    case available
    case backendNotInstalled(VPNBackend)
}

/// The installed adapters, at most one per backend.
public struct EngineAdapterRegistry: Sendable {
    private let adapters: [VPNBackend: any EngineAdapter]

    /// No adapters: the production foundation state. Connect reports
    /// `backendNotInstalled` and no credential slots are declared.
    public static let none = EngineAdapterRegistry(adapters: [])

    /// A later adapter for the same backend replaces an earlier one.
    public init(adapters: [any EngineAdapter]) {
        var map: [VPNBackend: any EngineAdapter] = [:]
        for adapter in adapters { map[adapter.backend] = adapter }
        self.adapters = map
    }

    public func adapter(for backend: VPNBackend) -> (any EngineAdapter)? {
        adapters[backend]
    }

    public func availability(for backend: VPNBackend) -> EngineAvailability {
        adapters[backend] == nil ? .backendNotInstalled(backend) : .available
    }
}
