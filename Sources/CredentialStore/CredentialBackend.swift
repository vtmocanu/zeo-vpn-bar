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

    /// Reads the stored secret, moving it to the caller. Returns `nil` when no
    /// item exists. Throws ``CredentialStoreError/interactionNotAllowed`` when the
    /// Keychain is locked so the store can enter waiting-for-access.
    func copy(_ key: CredentialItemKey) throws -> SecretBytes?

    /// `SecItemAdd`. Throws ``CredentialStoreError/duplicateItem`` when an item
    /// already exists; never overwrites.
    func add(_ key: CredentialItemKey, secret: borrowing SecretBytes) throws

    /// `SecItemUpdate`. Throws ``CredentialStoreError/itemNotFound`` when no item
    /// exists; replaces the value in place.
    func update(_ key: CredentialItemKey, secret: borrowing SecretBytes) throws

    /// `SecItemDelete` for one item. Returns `true` when an item was removed,
    /// `false` when none existed. Idempotent by contract.
    func delete(_ key: CredentialItemKey) throws -> Bool

    /// Deletes every item belonging to `profileID`, regardless of slot. Returns
    /// the number removed. Used by profile-deletion cleanup, which may not know
    /// the exact slot set because slots are declared by engine adapters at
    /// runtime rather than persisted.
    func deleteAll(forProfile profileID: ProfileID) throws -> Int
}
