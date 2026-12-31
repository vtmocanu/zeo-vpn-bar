import Foundation
import VPNCore

/// The minimal set of Keychain generic-password operations ``CredentialStore``
/// needs, abstracted so behaviour can be driven deterministically.
///
/// The real implementation, ``SystemKeychainBackend``, maps each method directly
/// to a single `SecItem*` call. The in-memory `InMemoryCredentialBackend`, in the
/// test-only `CredentialStoreTestSupport` target, drives the same contract without
/// touching the real Keychain, which is required because the real Keychain
/// prompts or hangs under CI (PRD validation: "Keychain query
/// and state-machine tests through a fake store"; Risks: "Keychain integration
/// prompts or hangs CI").
///
/// ``add`` and ``update`` are deliberately separate rather than a single upsert so
/// that ``CredentialStore`` keeps the "update in place, add only when absent,
/// never delete-and-re-add" invariant explicit and testable (PRD "Planned
/// replacement behavior").
///
/// Implementations must be `Sendable`: ``CredentialStore`` is an actor and holds
/// the backend across its serialized operations.
public protocol CredentialBackend: Sendable {
    /// Whether an item exists for `key`. Must not require the Keychain to be
    /// unlocked (it does not return protected data).
    func exists(_ key: CredentialItemKey) throws -> Bool

    /// How the item for `key` relates to `binding`, or nil when none exists.
    /// Reads the item's attributes, never its secret.
    func match(_ key: CredentialItemKey, _ binding: CredentialBinding) throws -> CredentialBindingMatch?

    /// Reads the stored secret and what it was saved for in one query. Only an
    /// item saved for exactly `binding` gives its secret, moved to the caller.
    /// Throws ``CredentialStoreError/interactionNotAllowed`` when the Keychain
    /// is locked so the store can enter waiting-for-access.
    func copy(_ key: CredentialItemKey, for binding: CredentialBinding) throws -> CredentialReadOutcome

    /// `SecItemAdd`. Throws ``CredentialStoreError/duplicateItem`` when an item
    /// already exists; never overwrites.
    func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws

    /// `SecItemUpdate`. Throws ``CredentialStoreError/itemNotFound`` when no item
    /// exists; replaces the value and its binding in place, in one step.
    func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws

    /// `SecItemDelete` for one item. Returns `true` when an item was removed,
    /// `false` when none existed. Idempotent by contract.
    func delete(_ key: CredentialItemKey) throws -> Bool

    /// Deletes every item belonging to `profileID`, regardless of slot. Returns
    /// the number removed. Used by profile-deletion cleanup, which may not know
    /// the exact slot set because slots are declared by engine adapters at
    /// runtime rather than persisted.
    func deleteAll(forProfile profileID: ProfileID) throws -> Int

    /// The slots of `profileID` that hold an item. Reads no secret.
    func slots(forProfile profileID: ProfileID) throws -> [CredentialSlotID]
}

/// How a stored item relates to the servers and pins it is wanted for.
public enum CredentialBindingMatch: Equatable, Sendable {
    case same
    case otherServer
    /// The item was saved before items said for which servers they are.
    case withoutServer

    /// `stored` is the item's fingerprint attribute. Anything that is not
    /// exactly the wanted fingerprint is no match.
    public init(stored: Data?, wanted: CredentialBinding) {
        guard let stored, !stored.isEmpty else {
            self = .withoutServer
            return
        }
        self = stored == wanted.fingerprint ? .same : .otherServer
    }
}
