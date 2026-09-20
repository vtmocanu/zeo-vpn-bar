import Foundation

/// Errors surfaced by ``CredentialStore`` and its ``CredentialBackend``.
///
/// Every case is secret-free by construction. It carries only enum tags and, for
/// unclassified Keychain failures, the numeric `OSStatus`. No case ever retains a
/// secret, an account string, or any credential-bearing value, mirroring the
/// deliberately narrow `CredentialContractError` frozen by M1 (PRD "Secret
/// handling limits").
public enum CredentialStoreError: Error, Equatable, Sendable {
    /// A persist was attempted for a slot whose descriptor declares
    /// ``VPNCore/CredentialPersistencePolicy/forbidden``. Transient secrets
    /// (one-time codes, approval responses, session cookies) use a forbidden
    /// slot so that remembering them is rejected rather than silently persisted.
    case persistenceForbidden

    /// `SecItemAdd` reported an existing item (`errSecDuplicateItem`). The store
    /// recovers by updating in place; this is surfaced only when it escapes.
    case duplicateItem

    /// An update or read found no matching item (`errSecItemNotFound`) where one
    /// was required.
    case itemNotFound

    /// The Keychain is locked (`errSecInteractionNotAllowed`). This is NOT an
    /// authentication failure. On a read it becomes
    /// ``CredentialReadOutcome/waitingForCredentialAccess`` rather than an error.
    case interactionNotAllowed

    /// A Keychain operation failed for another reason. `status` is the raw
    /// `OSStatus`, which is a diagnostic code and never secret-bearing.
    case keychainFailure(status: Int32)
}
