import Foundation
import PrivilegedIPC
import VPNCore

/// Why an engine attempt failed, by fixed code. `invalidAuthResult` is raised
/// by the app only, when an auth result does not satisfy the engine-start
/// grammar.
public enum EngineFailureReason: String, CaseIterable, Sendable {
    case pinMismatch
    case samlRequired
    case unsupportedForm
    case gatewayUnreachable
    case gatewayRouteUnusable
    case runnerUntrusted
    case interfaceUnavailable
    case identityUnavailable
    case identityFileFailed
    /// The passphrase does not open the client certificate. Raised by the app
    /// only; no sign-in was sent.
    case certificatePassphrase
    case launchFailed
    case engineCrashed
    case engineExited
    case helperStopped
    case invalidMetadata
    case ipChangedOnReconnect
    case sessionRejected
    case invalidAuthResult
    /// By the app only: the settings or a key of an import are missing, or do
    /// not belong together.
    case importUnusable
    /// By the app only: the Keychain is locked, so a key of an import cannot
    /// be read now.
    case keychainLocked
    /// The passphrase does not open the private key. No server has seen it.
    case keyPassphrase
    /// By the app only: the installed helper does not know this engine.
    case helperTooOld

    // What an OpenVPN runner adds to the helper's reason.
    /// The certificate or its name is not the one that the import asks for.
    case serverCertificate
    case clientCertificate
    /// The lookup of a server's name got no answer, and no server was tried.
    case nameNotAnswered
    /// Nothing came back. A wrong TLS key looks the same.
    case serverNotAnswering
    /// The server answered before, so it may have got the sign-in, or it is
    /// not known whether it did.
    case serverLost
    case noCommonCipher
    case serverTooOld
    /// The server insists on a compression that is not allowed.
    case serverCompression
    /// The server answered, but no connection came about, and no other reason
    /// is known.
    case handshakeFailed
    /// The server said that it ends the connection, or a time without use that
    /// was agreed with it is over.
    case serverEnded
    /// After a reconnect the server gave another address or other settings.
    case networkSettingsChanged
    /// The helper could not apply or keep the route plan; the report's
    /// failure token says why.
    case networkApplyFailed
    /// The helper refused the start: another routed engine is active.
    case routeSliceBusy
}

/// An engine's redacted diagnostics for the current attempt: the merged
/// window the details view shows, plus each producer's own window so a
/// follower can tell new lines from old ones. Lines produced in the app carry
/// an exact append count. The helper's window is replaced on each status
/// poll; following it is exact only when the helper sends its count too.
public struct EngineDiagnostics: Equatable, Sendable {
    /// The most lines any window holds.
    public static let windowLines = 16

    /// The merged window, oldest first: app-side lines, then helper lines.
    public let lines: [EngineDiagnosticLine]
    /// App-side lines appended this attempt, including those that have left
    /// ``localWindow``.
    public let localAppended: UInt64
    public let localWindow: [EngineDiagnosticLine]
    /// The same count for the helper's lines; nil when it sent none.
    public let helperAppended: UInt64?
    public let helperWindow: [EngineDiagnosticLine]

    public init(localAppended: UInt64, localWindow: [EngineDiagnosticLine], helperAppended: UInt64? = nil, helperWindow: [EngineDiagnosticLine]) {
        let local = Array(localWindow.suffix(Self.windowLines))
        let helper = Array(helperWindow.suffix(Self.windowLines))
        self.localAppended = max(localAppended, UInt64(local.count))
        self.localWindow = local
        self.helperAppended = helperAppended
        self.helperWindow = helper
        lines = Array((local + helper).suffix(Self.windowLines))
    }

    /// A single app-side window whose lines are all the producer appended.
    public init(_ lines: [EngineDiagnosticLine]) {
        self.init(localAppended: UInt64(lines.count), localWindow: lines, helperWindow: [])
    }

    public static let empty = EngineDiagnostics([])
}

/// One yes of the user on its way to the helper. The same proposal can be
/// answered twice, so its digest does not tell two of them apart.
public struct NamesAnswerID: Hashable, Sendable {
    private let value = UUID()
    public init() {}
}

/// What an engine reported for one attempt. Fixed codes and validated values
/// only: redacted bounded diagnostics, no secrets or profile fields, so an event
/// cannot be routed by content.
public enum EngineEventKind: Equatable, Sendable {
    /// The gateway asked for input the user must give.
    case authenticationChallenge(GatewayAuthForm)
    case authenticated
    case authenticationRejected
    case connected
    /// Kept for engines without a tunnel interface.
    case exited(status: Int32?)
    /// The tunnel interface is up; treated exactly as ``connected``.
    case tunnelUp(interfaceName: TunnelInterfaceName)
    case metadataReceived(EngineNetworkMetadata)
    case reconnecting
    case diagnosticsUpdated(EngineDiagnostics)
    /// The helper's route report changed.
    case networkReported(EngineNetworkReport)
    /// The latest report is from a status that was asked for after the answer
    /// to this yes of the user.
    case namesAnswerReported(NamesAnswerID)
    /// The server wants a range outside the VPN that could not be read. In its
    /// own words, untrusted, or nil when they are not known.
    case exclusionUnreadable(range: String?)
    case failed(EngineFailureReason)
}

/// What a session last observed of its route-slice engine. Read
/// synchronously, so a stop that timed out cannot block the reader.
public struct EngineNetworkSnapshot: Equatable, Sendable {
    /// An engine start was sent: the helper may have applied routes.
    public var engineStartSent: Bool
    /// The latest report read from any status; nil if none was observed.
    public var report: EngineNetworkReport?

    public init(engineStartSent: Bool = false, report: EngineNetworkReport? = nil) {
        self.engineStartSent = engineStartSent
        self.report = report
    }
}

/// Whether a challenge response reached the prompt it answers.
public enum ChallengeDelivery: Equatable, Sendable {
    case accepted
    /// The prompt was already answered or replaced; the response was wiped.
    case stalePrompt
}

/// Whether a profile carries everything its engine needs to connect.
public enum EngineProfileReadiness: Equatable, Sendable {
    case ready
    case incomplete
}

/// What an attempt signs in with: the values it needs, and what a saved value
/// must have been saved for.
public struct EngineSignIn: Equatable, Sendable {
    public let slots: [CredentialSlotDescriptor]
    public let binding: CredentialBinding
    /// The OpenVPN import that the questions are from. A saved value can stay
    /// good for the next import; what is entered for this one cannot.
    public let importID: OpenVPNImportID?

    public init(slots: [CredentialSlotDescriptor], binding: CredentialBinding, importID: OpenVPNImportID? = nil) {
        self.slots = slots
        self.binding = binding
        self.importID = importID
    }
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

    /// Delivers the user's answers to the current prompt. A response for any
    /// other prompt is `stalePrompt`. The response is consumed and wiped
    /// either way.
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery

    /// Abandons the named prompt, ending the attempt's authentication.
    func cancelChallenge(promptID: ChallengePromptID) async

    /// Stops the engine. The runtime bounds the wait with the disconnect timeout.
    func stop() async

    /// Asks a connected engine for a new connection with the sign-in it has.
    /// Whether it was told; what follows comes as events.
    func reconnect() async -> Bool

    /// Hands on the user's yes to the names that `digest` stands for.
    func approveNames(_ digest: DNSProposalDigest, answer: NamesAnswerID) async -> EngineCallOutcome<DNSApproveResult>

    /// The latest route facts, without waiting.
    var networkSnapshot: EngineNetworkSnapshot { get }
}

extension EngineSession {
    /// Sessions without an engine that can do it.
    public func reconnect() async -> Bool { false }
    public func approveNames(_ digest: DNSProposalDigest, answer: NamesAnswerID) async -> EngineCallOutcome<DNSApproveResult> { .failed(.unavailable) }
}

extension EngineSession {
    /// Sessions that never start a helper engine have nothing to report.
    public var networkSnapshot: EngineNetworkSnapshot { EngineNetworkSnapshot() }
}

/// A VPN engine backend. Production installs the OpenConnect adapter; the
/// deterministic fake lives only in test targets.
public protocol EngineAdapter: Sendable {
    var backend: VPNBackend { get }

    /// The slots that the profile alone tells. Ask ``signIn(for:)`` instead,
    /// which an engine with settings of its own answers from them.
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor]

    /// What an attempt for `profile` signs in with. It may read files, but no
    /// credential. Nil when settings that the engine keeps for itself are
    /// missing or do not belong to the profile: then there is no attempt.
    func signIn(for profile: VPNProfile) async -> EngineSignIn?

    /// Whether `profile` is complete enough to connect. Connect refuses an
    /// incomplete profile before any credential or helper call. It may read
    /// files, but no credential.
    func readiness(for profile: VPNProfile) async -> EngineProfileReadiness

    /// A session for one attempt. `lease` is a revocable, non-owning handle to
    /// the attempt's helper lease; after the lease is released every call on it
    /// answers lease-released without any I/O.
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession
}

extension EngineAdapter {
    /// For engines whose settings are all in the profile.
    public func signIn(for profile: VPNProfile) async -> EngineSignIn? {
        EngineSignIn(slots: credentialSlots(for: profile), binding: CredentialBinding(profile: profile))
    }
}

/// Whether a profile's backend has an installed adapter.
public enum EngineAvailability: Equatable, Sendable {
    case available
    case backendNotInstalled(VPNBackend)
}

/// The installed adapters, at most one per backend.
public struct EngineAdapterRegistry: Sendable {
    private let adapters: [VPNBackend: any EngineAdapter]

    /// No adapters, for graphs without a backend. Connect reports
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
