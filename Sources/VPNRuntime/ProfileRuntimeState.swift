import PrivilegedIPC
import VPNCore

/// Why an attempt paused for authentication input.
public enum AuthenticationPrompt: Equatable, Sendable {
    /// The listed adapter-declared slots have no usable value for this attempt.
    case credentials([CredentialSlotID])
    /// The engine relayed a gateway sign-in form for the user to answer.
    case engineChallenge(GatewayAuthForm)
}

/// The phase whose deadline expired.
public enum TimedPhase: Equatable, Sendable {
    case connecting
    case disconnecting
}

/// Why the helper refused or could not serve a lease request. Closed values only.
public enum HelperDenial: Equatable, Sendable {
    /// The helper request could not be completed.
    case helper(HelperFailure)
    /// The write-ahead lease intent could not be persisted, so this create
    /// try was not sent. The helper may still have been called earlier in the
    /// attempt: by an earlier create try or by recovering the profile's own
    /// outstanding intents.
    case leaseIntentNotRecorded
}

/// Separate failure causes (PRD "Runtime coordination"). Locked credential access
/// and a persistence warning are states, never failures.
public enum RuntimeFailureCause: Equatable, Sendable {
    case userCancelled
    case authenticationRejected
    case helperDenied(HelperDenial)
    case timedOut(TimedPhase)
    case processExited(status: Int32?)
    case cleanupFailed
    case credentialStoreFailure(status: Int32)
    case pinMismatch
    case samlRequired
    case unsupportedForm
    case gatewayUnreachable
    case gatewayRouteUnusable
    /// Nothing arrived through the tunnel, also after the rescue.
    case stoppedPassingData
    case runnerUntrusted
    case interfaceUnavailable
    case identityUnavailable
    case identityFileFailed
    case certificatePassphrase
    case launchFailed
    case engineCrashed
    case engineExited
    case helperStopped
    case invalidMetadata
    case ipChangedOnReconnect
    case sessionRejected
    case invalidAuthResult
    case importUnusable
    case keychainLocked
    case keyPassphrase
    case helperTooOld
    case serverCertificate
    case clientCertificate
    case nameNotAnswered
    case serverNotAnswering
    case serverLost
    case noCommonCipher
    case serverTooOld
    case serverCompression
    case handshakeFailed
    case serverEnded
    case networkSettingsChanged
    /// The range in the server's own words, which are untrusted text.
    case exclusionUnreadable(range: String?)
    case networkApplyFailed
    /// The helper refused the engine start: another routed engine is active.
    case routeSliceBusy

    /// The cause with the same name as an engine failure reason.
    public init(_ reason: EngineFailureReason) {
        switch reason {
        case .pinMismatch: self = .pinMismatch
        case .samlRequired: self = .samlRequired
        case .unsupportedForm: self = .unsupportedForm
        case .gatewayUnreachable: self = .gatewayUnreachable
        case .gatewayRouteUnusable: self = .gatewayRouteUnusable
        case .runnerUntrusted: self = .runnerUntrusted
        case .interfaceUnavailable: self = .interfaceUnavailable
        case .identityUnavailable: self = .identityUnavailable
        case .identityFileFailed: self = .identityFileFailed
        case .certificatePassphrase: self = .certificatePassphrase
        case .launchFailed: self = .launchFailed
        case .engineCrashed: self = .engineCrashed
        case .engineExited: self = .engineExited
        case .helperStopped: self = .helperStopped
        case .invalidMetadata: self = .invalidMetadata
        case .ipChangedOnReconnect: self = .ipChangedOnReconnect
        case .sessionRejected: self = .sessionRejected
        case .invalidAuthResult: self = .invalidAuthResult
        case .importUnusable: self = .importUnusable
        case .keychainLocked: self = .keychainLocked
        case .keyPassphrase: self = .keyPassphrase
        case .helperTooOld: self = .helperTooOld
        case .serverCertificate: self = .serverCertificate
        case .clientCertificate: self = .clientCertificate
        case .nameNotAnswered: self = .nameNotAnswered
        case .serverNotAnswering: self = .serverNotAnswering
        case .serverLost: self = .serverLost
        case .noCommonCipher: self = .noCommonCipher
        case .serverTooOld: self = .serverTooOld
        case .serverCompression: self = .serverCompression
        case .handshakeFailed: self = .handshakeFailed
        case .serverEnded: self = .serverEnded
        case .networkSettingsChanged: self = .networkSettingsChanged
        case .networkApplyFailed: self = .networkApplyFailed
        case .routeSliceBusy: self = .routeSliceBusy
        }
    }
}

/// A fixed, positive code table for helper cleanup failures, persisted in the
/// cleanup manifest's `failed(retryable:code:)`. Credential failures store the
/// raw `OSStatus` instead. The two are never confused because a stored code is
/// interpreted by its step kind (`credentialSweep` vs. `helperLeaseRecover`),
/// not by its sign or range.
public enum CleanupFailureCode: Int, CaseIterable, Sendable {
    case unavailable = 1
    case malformedResponse = 2
    case requestIDMismatch = 3
    case internalFailure = 4
    case quiescing = 5
    case conflict = 6
    case notFound = 7
    case notNegotiated = 8
    case invalidRequest = 9
    case invalidArgument = 10
    case protocolVersionMismatch = 11
    case noCommonProtocolVersion = 12
    case unknownOperation = 13

    /// Whether an explicit later retry may succeed. `conflict` cannot tell a
    /// cross-profile binding from an ownership mismatch and needs a human.
    /// Retryable never means "eventually succeeds"; the runtime never loops.
    public var isRetryable: Bool {
        switch self {
        case .unavailable, .malformedResponse, .requestIDMismatch, .internalFailure, .quiescing:
            return true
        case .conflict, .notFound, .notNegotiated, .invalidRequest, .invalidArgument,
             .protocolVersionMismatch, .noCommonProtocolVersion, .unknownOperation:
            return false
        }
    }

    public init(_ failure: HelperFailure) {
        switch failure {
        case .unavailable: self = .unavailable
        case .malformedResponse: self = .malformedResponse
        case .requestIDMismatch: self = .requestIDMismatch
        case .protocolError(let code):
            switch code {
            case .internalFailure: self = .internalFailure
            case .quiescing: self = .quiescing
            case .conflict: self = .conflict
            case .notFound: self = .notFound
            case .notNegotiated: self = .notNegotiated
            case .invalidRequest: self = .invalidRequest
            case .invalidArgument: self = .invalidArgument
            case .protocolVersionMismatch: self = .protocolVersionMismatch
            case .noCommonProtocolVersion: self = .noCommonProtocolVersion
            case .unknownOperation: self = .unknownOperation
            // The persisted code table has no slice code (a default build
            // must read every stored code); the UI names it from the failure.
            case .routeSliceBusy: self = .conflict
            }
        }
    }
}

/// One outstanding cleanup failure. Closed values only.
public enum CleanupFailure: Equatable, Sendable {
    /// A CredentialStore deletion failed with this `OSStatus`.
    case credential(status: Int32)
    /// A helper lease release or recovery failed.
    case helper(CleanupFailureCode)
    /// The cleanup outcome could not be recorded in ProfileStore.
    case recordFailed
    /// Removing the app-owned client certificate copy failed with this errno.
    case clientIdentity(errno: Int32)
}

/// A secret-free summary of cleanup that is still owed for one profile.
public struct CleanupSummary: Equatable, Sendable {
    public enum Scope: Equatable, Sendable {
        /// A live profile's lease could not be released after an attempt ended.
        case leaseRelease
        /// A deleted profile's cleanup manifest entry is not finished.
        case profileDeletion
    }

    public let scope: Scope
    /// Whether every outstanding failure may be retried explicitly.
    public let retryable: Bool
    public let failures: [CleanupFailure]

    public init(scope: Scope, retryable: Bool, failures: [CleanupFailure]) {
        self.scope = scope
        self.retryable = retryable
        self.failures = failures
    }
}

/// The explicit per-profile lifecycle (PRD "Runtime coordination"). Associated
/// values are closed enums, IDs, or status codes: never text, errors, secrets,
/// or display names.
public enum ProfileRuntimeState: Equatable, Sendable {
    case disconnected
    case connecting(AttemptID)
    case waitingForAuthentication(AttemptID, AuthenticationPrompt)
    case waitingForCredentialAccess(AttemptID)
    case finalizingCredentials(AttemptID)
    case connected(AttemptID)
    /// Latest failed save status per slot, held only for this attempt.
    case connectedWithPersistenceWarning(AttemptID, slots: [CredentialSlotID: Int32])
    case disconnecting(AttemptID)
    case cleanupPending(CleanupSummary)
    case failed(RuntimeFailureCause)

    /// The attempt this state belongs to, if any.
    public var attemptID: AttemptID? {
        switch self {
        case .connecting(let id), .waitingForAuthentication(let id, _), .waitingForCredentialAccess(let id),
             .finalizingCredentials(let id), .connected(let id), .connectedWithPersistenceWarning(let id, _),
             .disconnecting(let id):
            return id
        case .disconnected, .cleanupPending, .failed:
            return nil
        }
    }
}
