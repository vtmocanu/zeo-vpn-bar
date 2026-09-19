import Foundation

/// Errors surfaced by ``ProfileStore`` operations.
///
/// Every case is secret-free by construction: it carries only enum tags and an
/// `errno` value, never file bytes, credentials, or profile content.
public enum ProfileStoreError: Error, Equatable, Sendable {
    /// A query or mutation was attempted before ``ProfileStore/load()``.
    case notLoaded
    /// A profile mutation was attempted while the store is in recovery.
    case recoveryRequired
    /// A recovery action was attempted while the store is not in recovery.
    case notInRecovery
    /// Restore was requested but no decodable validated backup exists.
    case backupUnavailable
    /// Upserting would exceed `VPNProfileContract.maximumProfiles`.
    case profileLimitExceeded
    /// A profile with the same identity already exists in the catalog.
    case duplicateProfileID
    /// The referenced profile is not present in the catalog.
    case profileNotFound
    /// A low-level file operation failed; `code` is the captured `errno`.
    case ioFailure(code: Int32)
    /// Bytes written to disk did not decode back to the intended value.
    case writeVerificationFailed
    /// The cleanup manifest on disk could not be decoded or validated.
    case manifestCorrupt
}
