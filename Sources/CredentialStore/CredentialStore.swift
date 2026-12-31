import Foundation
import Security
import VPNCore

/// Manages the lifecycle of remembered credentials backed by the macOS Keychain.
///
/// The store owns Keychain access on behalf of the unprivileged app and models the
/// credential state machine explicitly (PRD "Credential lifecycle"). It is an
/// actor so every transition is serialized, and it holds a ``CredentialBackend``
/// so tests drive the same logic against `InMemoryCredentialBackend` (in the
/// test-only `CredentialStoreTestSupport` target) instead of the real Keychain.
///
/// Design invariants enforced here:
///
/// - **Attempt-scoped writes.** A staged candidate carries the attempt that
///   produced it. Only a matching authentication-success event may commit it; a
///   stale or unrelated event never overwrites a saved value
///   (PRD "Replace an expired credential").
/// - **One set of servers.** Every item records the servers and pins it was saved
///   for. A read for any other set gives no secret, only the reason.
/// - **Update in place.** Persisting checks existence and uses
///   ``CredentialBackend/update(_:secret:binding:)`` when an item exists, adding only when
///   absent, and never deletes-and-re-adds on ordinary replacement.
/// - **Persistence is distinct from authentication.** A failed persist after
///   authentication succeeds becomes ``CredentialState/persistenceWarning``; the
///   previous item is retained and the candidate is kept for retry.
/// - **Never mutates profile storage.** The store returns idempotent deletion
///   outcomes only; it has no reference to profile persistence. ProfileStore alone
///   owns the cleanup manifest (PRD "parallel ownership manifest").
/// - **Secrets stay in ``VPNCore/SecretBytes``.** In-memory secrets are never
///   converted to `String`; errors and outcomes carry no secret-bearing value.
public actor CredentialStore {
    private let backend: CredentialBackend

    /// The single in-memory candidate per (profile, slot) for the active attempt.
    /// Replacing an entry drops the prior candidate, whose secret is wiped by
    /// ``VPNCore/SecretBytes`` on deinit.
    private var candidates: [CredentialItemKey: StagedCandidate] = [:]

    /// Keys whose most recent persist failed after authentication succeeded. Set
    /// only while the candidate is still held for retry.
    private var persistenceWarnings: Set<CredentialItemKey> = []

    /// Keys whose deletion was requested but not confirmed removed.
    private var deletionPending: Set<CredentialItemKey> = []

    /// Creates a store over an explicit backend. Tests inject
    /// `InMemoryCredentialBackend` from the test-only `CredentialStoreTestSupport`
    /// target.
    public init(backend: CredentialBackend) {
        self.backend = backend
    }

    /// Creates a store over the real Data Protection Keychain. Not exercised in
    /// CI (see ``SystemKeychainBackend``).
    public init() {
        self.backend = SystemKeychainBackend()
    }

    // MARK: State

    /// The composite state for one (profile, slot).
    ///
    /// Never returns ``CredentialState/waitingForCredentialAccess`` because a
    /// state query does not read protected data; only ``loadSecret(profileID:slotID:binding:)``
    /// can enter waiting-for-access.
    public func currentState(
        profileID: ProfileID,
        slotID: CredentialSlotID,
        binding: CredentialBinding
    ) throws -> CredentialState {
        let key = CredentialItemKey(profileID: profileID, slotID: slotID)
        if let candidate = candidates[key] {
            if persistenceWarnings.contains(key) { return .persistenceWarning }
            return candidate.remember ? .pendingReplacement : .memoryOnly
        }
        if deletionPending.contains(key) { return .deletionPending }
        do {
            switch try backend.match(key, binding) {
            case nil: return .absent
            case .same?: return .saved
            case .otherServer?: return .savedForOtherServer
            case .withoutServer?: return .savedWithoutServer
            }
        } catch CredentialStoreError.interactionNotAllowed {
            // Locked: only whether an item exists can be told.
            return (try backend.exists(key)) ? .saved : .absent
        }
    }

    // MARK: Reading

    /// Reads a saved secret for reconnect, if it was saved for `binding`.
    ///
    /// A locked Keychain returns ``CredentialReadOutcome/waitingForCredentialAccess``
    /// rather than an error and never modifies the saved item
    /// (PRD "Wait for Keychain access"). Any other Keychain failure is thrown.
    public func loadSecret(
        profileID: ProfileID,
        slotID: CredentialSlotID,
        binding: CredentialBinding
    ) throws -> CredentialReadOutcome {
        do {
            return try backend.copy(CredentialItemKey(profileID: profileID, slotID: slotID), for: binding)
        } catch CredentialStoreError.interactionNotAllowed {
            return .waitingForCredentialAccess
        }
    }

    // MARK: Direct remember (settings opt-in)

    /// Persists a secret immediately as an explicit opt-in remember, used by the
    /// settings path where there is no in-flight authentication attempt.
    ///
    /// Refuses a slot whose descriptor forbids persistence, so transient secrets
    /// (one-time codes, approval responses, session cookies) declared with a
    /// forbidden policy can never be remembered (PRD: "Never persist OTP values,
    /// interactive approval responses, session cookies, or decrypted transient
    /// credentials").
    public func save(
        profileID: ProfileID,
        descriptor: CredentialSlotDescriptor,
        binding: CredentialBinding,
        secret: consuming SecretBytes
    ) throws {
        guard descriptor.persistencePolicy == .allowed else {
            throw CredentialStoreError.persistenceForbidden
        }
        let key = CredentialItemKey(profileID: profileID, slotID: descriptor.id)
        try persist(key, secret: secret, binding: binding)
        clearCandidate(key)
        persistenceWarnings.remove(key)
        deletionPending.remove(key)
    }

    // MARK: Attempt-scoped candidate flow

    /// Stages a candidate secret for the current attempt.
    ///
    /// With `remember` off the candidate is held in memory only and is never
    /// persisted (``CredentialState/memoryOnly``). With `remember` on it awaits a
    /// matching authentication-success event (``CredentialState/pendingReplacement``).
    /// Staging a candidate for a forbidden slot with `remember` on is refused.
    ///
    /// The candidate keeps `binding` until it is saved, on a retry too.
    ///
    /// A new candidate supersedes any prior candidate for the same (profile, slot)
    /// and clears a prior persistence warning.
    @discardableResult
    public func stageCandidate(
        profileID: ProfileID,
        descriptor: CredentialSlotDescriptor,
        attemptID: AttemptID,
        binding: CredentialBinding,
        secret: consuming SecretBytes,
        remember: Bool
    ) throws -> CredentialState {
        // Fail closed: only an explicitly `.allowed` policy may be remembered, so
        // a future policy case is refused by default rather than persisted. This
        // matches the allowlist gate in `save(...)`.
        if remember && descriptor.persistencePolicy != .allowed {
            throw CredentialStoreError.persistenceForbidden
        }
        let key = CredentialItemKey(profileID: profileID, slotID: descriptor.id)
        candidates[key] = StagedCandidate(attemptID: attemptID, binding: binding, remember: remember, secret: secret)
        persistenceWarnings.remove(key)
        return remember ? .pendingReplacement : .memoryOnly
    }

    /// Commits the staged candidate when the owning attempt authenticates.
    ///
    /// Returns ``CredentialCommitOutcome/ignoredStaleAttempt`` for any attempt ID
    /// that does not match the staged candidate, leaving the saved value
    /// untouched. With remembering off the candidate is discarded without
    /// persisting. A persist failure yields
    /// ``CredentialCommitOutcome/persistenceWarning(status:)`` and keeps the
    /// candidate for ``retryPersistence(profileID:slotID:attemptID:)``.
    @discardableResult
    public func commitOnAuthenticationSuccess(
        profileID: ProfileID,
        slotID: CredentialSlotID,
        attemptID: AttemptID
    ) -> CredentialCommitOutcome {
        attemptPersist(CredentialItemKey(profileID: profileID, slotID: slotID), attemptID: attemptID)
    }

    /// Retries a persist that failed after authentication succeeded. Behaves like
    /// ``commitOnAuthenticationSuccess(profileID:slotID:attemptID:)`` because the
    /// candidate is still held.
    @discardableResult
    public func retryPersistence(
        profileID: ProfileID,
        slotID: CredentialSlotID,
        attemptID: AttemptID
    ) -> CredentialCommitOutcome {
        attemptPersist(CredentialItemKey(profileID: profileID, slotID: slotID), attemptID: attemptID)
    }

    /// Discards the in-memory candidate for an ended or cancelled attempt.
    ///
    /// Ignores a stale attempt ID so ending one attempt cannot drop another's
    /// candidate. The saved Keychain item is never touched.
    public func discardCandidate(
        profileID: ProfileID,
        slotID: CredentialSlotID,
        attemptID: AttemptID
    ) {
        let key = CredentialItemKey(profileID: profileID, slotID: slotID)
        guard let candidate = candidates[key], candidate.attemptID == attemptID else { return }
        clearCandidate(key)
        persistenceWarnings.remove(key)
    }

    // MARK: Imported keys

    /// Saves a key of an imported OpenVPN profile and reads it back. A new
    /// import has new slots, so this never replaces the key that is in use.
    public func saveOpenVPNKey(
        profileID: ProfileID, slotID: CredentialSlotID, binding: CredentialBinding, secret: borrowing SecretBytes
    ) throws {
        let key = CredentialItemKey(profileID: profileID, slotID: slotID)
        try backend.add(key, secret: secret, binding: binding)
        guard case .found(let stored) = try backend.copy(key, for: binding),
              stored.withUnsafeBytes({ stored in secret.withUnsafeBytes { stored.elementsEqual($0) } })
        else { throw CredentialStoreError.keychainFailure(status: errSecInternalError) }
    }

    /// The slots of a profile that hold a key of any import.
    public func openVPNKeySlots(profileID: ProfileID) throws -> [CredentialSlotID] {
        try backend.slots(forProfile: profileID).filter(OpenVPNKey.isKey)
    }

    // MARK: Forget and delete

    /// Requests deletion of one (profile, slot) item, used by Forget and
    /// Remember-off.
    ///
    /// Idempotent: an absent item returns ``CredentialDeletionOutcome/alreadyAbsent``.
    /// A failure returns ``CredentialDeletionOutcome/failed(status:retryable:)`` and
    /// leaves the state visible and retryable rather than claiming success
    /// (PRD "Planned forgetting and deletion"). Any in-memory candidate for the
    /// slot is dropped first.
    @discardableResult
    public func forget(profileID: ProfileID, slotID: CredentialSlotID) -> CredentialDeletionOutcome {
        let key = CredentialItemKey(profileID: profileID, slotID: slotID)
        clearCandidate(key)
        persistenceWarnings.remove(key)
        do {
            let removed = try backend.delete(key)
            deletionPending.remove(key)
            return removed ? .removed : .alreadyAbsent
        } catch {
            deletionPending.insert(key)
            return .failed(status: statusCode(from: error), retryable: true)
        }
    }

    /// Deletes every remembered item for a profile as part of profile-deletion
    /// cleanup.
    ///
    /// Returns an idempotent outcome and never mutates profile storage. The
    /// runtime coordinator advances ProfileStore's cleanup manifest from this
    /// result (PRD "Forget credentials or delete a profile"). In-memory candidates
    /// and warnings for the profile are dropped first.
    @discardableResult
    public func purge(profileID: ProfileID) -> CredentialDeletionOutcome {
        for key in candidates.keys.filter({ $0.profileID == profileID }) {
            clearCandidate(key)
        }
        persistenceWarnings = persistenceWarnings.filter { $0.profileID != profileID }
        do {
            let removed = try backend.deleteAll(forProfile: profileID)
            deletionPending = deletionPending.filter { $0.profileID != profileID }
            return removed > 0 ? .removed : .alreadyAbsent
        } catch {
            return .failed(status: statusCode(from: error), retryable: true)
        }
    }

    // MARK: Internals

    private func attemptPersist(_ key: CredentialItemKey, attemptID: AttemptID) -> CredentialCommitOutcome {
        guard let candidate = candidates[key] else { return .noCandidate }
        guard candidate.attemptID == attemptID else { return .ignoredStaleAttempt }
        guard candidate.remember else {
            clearCandidate(key)
            return .notPersistedMemoryOnly
        }
        do {
            try candidate.withSecret { try persist(key, secret: $0, binding: candidate.binding) }
            clearCandidate(key)
            persistenceWarnings.remove(key)
            // A value is now durably saved, so any prior failed-deletion marker is
            // stale; clear it so `currentState` reports `.saved` rather than a
            // lingering `.deletionPending` (mirrors `save(...)`).
            deletionPending.remove(key)
            return .saved
        } catch {
            persistenceWarnings.insert(key)
            return .persistenceWarning(status: statusCode(from: error))
        }
    }

    /// Persists `secret` for `key`, updating in place when an item exists and
    /// adding only when absent. Never deletes-and-re-adds
    /// (PRD "Planned replacement behavior"). The add/duplicate branch tolerates a
    /// concurrent add by falling back to update.
    private func persist(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        if try backend.exists(key) {
            try backend.update(key, secret: secret, binding: binding)
        } else {
            do {
                try backend.add(key, secret: secret, binding: binding)
            } catch CredentialStoreError.duplicateItem {
                try backend.update(key, secret: secret, binding: binding)
            }
        }
    }

    private func clearCandidate(_ key: CredentialItemKey) {
        candidates[key] = nil
    }

    private func statusCode(from error: any Error) -> Int32 {
        guard let error = error as? CredentialStoreError else { return errSecInternalError }
        switch error {
        case .keychainFailure(let status): return status
        case .interactionNotAllowed: return errSecInteractionNotAllowed
        case .itemNotFound: return errSecItemNotFound
        case .duplicateItem: return errSecDuplicateItem
        case .persistenceForbidden: return errSecParam
        }
    }
}

/// An in-memory candidate held for one attempt. A reference type so it can live in
/// a dictionary while carrying a move-only ``VPNCore/SecretBytes``; the secret is
/// wiped when the candidate is dropped.
private final class StagedCandidate {
    let attemptID: AttemptID
    let binding: CredentialBinding
    let remember: Bool
    private var secret: SecretBytes

    init(attemptID: AttemptID, binding: CredentialBinding, remember: Bool, secret: consuming SecretBytes) {
        self.attemptID = attemptID
        self.binding = binding
        self.remember = remember
        self.secret = secret
    }

    /// Borrows the held secret for the duration of `body`, keeping the move-only
    /// value in place. Used to hand the secret to the backend without copying it
    /// out of the candidate.
    borrowing func withSecret<R>(_ body: (borrowing SecretBytes) throws -> R) rethrows -> R {
        try body(secret)
    }
}
