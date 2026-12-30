import Foundation
import VPNCore

/// The observable credential state for one (profile, slot).
///
/// This is the explicit model of the lifecycle the PRD requires
/// (PRD "Credential lifecycle": saved, memory-only, pending-replacement, locked,
/// deletion-pending, persistence-warning). Remembering defaults to off, so a slot
/// with no saved item and no staged candidate is ``absent``.
///
/// ``waitingForCredentialAccess`` is produced only by a read against a locked
/// Keychain (see ``CredentialReadOutcome``); the composite
/// ``CredentialStore/currentState(profileID:slotID:)`` never returns it because a
/// state query does not read protected data.
public enum CredentialState: Equatable, Sendable {
    /// No saved item and no staged candidate.
    case absent
    /// A Keychain item exists for this (profile, slot), saved for the
    /// profile's present servers and pins.
    case saved
    /// An item exists, but it was saved for other servers or pins. It is not
    /// used; it stays until a new one replaces it or Forget removes it.
    case savedForOtherServer
    /// An item exists that does not say for which servers it was saved. It is
    /// treated like ``savedForOtherServer``.
    case savedWithoutServer
    /// A candidate is held in memory for the current attempt with remembering
    /// off; it is never persisted and is discarded when the attempt ends.
    case memoryOnly
    /// A candidate is staged with remembering on, awaiting a matching
    /// authentication-success event before it may replace the saved value.
    case pendingReplacement
    /// A read entered waiting-for-access because the Keychain was locked. The
    /// saved item is untouched; the attempt pauses until unlock or cancellation.
    case waitingForCredentialAccess
    /// A deletion (Forget / Remember-off) has been requested but not yet
    /// confirmed removed; the remembered state stays visible and retryable.
    case deletionPending
    /// Authentication succeeded but persisting the candidate failed. The previous
    /// item (if any) is retained and the caller may retry saving.
    case persistenceWarning
}

/// The result of committing a staged candidate on authentication success.
public enum CredentialCommitOutcome: Equatable, Sendable {
    /// The candidate was persisted (via update when an item existed, otherwise
    /// add). It is no longer held in memory.
    case saved
    /// Remembering was off, so the candidate was discarded without persisting.
    case notPersistedMemoryOnly
    /// Persistence failed after authentication succeeded. The previous item is
    /// retained, the candidate is kept for retry, and `status` is the raw
    /// `OSStatus`.
    case persistenceWarning(status: Int32)
    /// The success event named an attempt that does not match the staged
    /// candidate (a stale or unrelated event). Nothing was persisted and the
    /// saved value was not touched.
    case ignoredStaleAttempt
    /// No candidate is staged for this (profile, slot).
    case noCandidate
}

/// The idempotent result of a deletion request.
public enum CredentialDeletionOutcome: Equatable, Sendable {
    /// An item was found and removed.
    case removed
    /// No matching item existed; deletion is a no-op success.
    case alreadyAbsent
    /// Deletion failed. The remembered state stays visible and retryable;
    /// `status` is the raw `OSStatus` and `retryable` is always true because a
    /// failed deletion may be retried.
    case failed(status: Int32, retryable: Bool)

    /// Whether the item is confirmed gone. Forget / Remember-off must not claim
    /// success unless this is true (PRD "Planned forgetting and deletion").
    public var isConfirmedGone: Bool {
        switch self {
        case .removed, .alreadyAbsent: return true
        case .failed: return false
        }
    }
}

/// The result of reading a saved secret.
///
/// Move-only because ``found`` carries a ``VPNCore/SecretBytes``. Callers consume
/// it and access the bytes through the scoped accessor; there is no copyable
/// snapshot of the secret.
public enum CredentialReadOutcome: ~Copyable, Sendable {
    /// The saved secret, moved to the caller.
    case found(SecretBytes)
    /// No item exists for this (profile, slot).
    case absent
    /// The item was saved for other servers or pins; its secret is not given.
    case savedForOtherServer
    /// The item does not say for which servers it was saved; its secret is
    /// not given.
    case savedWithoutServer
    /// The Keychain was locked. This is not an authentication failure and does
    /// not modify the saved item; the caller waits for unlock or cancels.
    case waitingForCredentialAccess
}
