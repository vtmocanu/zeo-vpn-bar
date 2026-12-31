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
    /// A cleanup-manifest operation was attempted while the manifest is in
    /// recovery (corrupt on disk); healthy profiles remain usable.
    case manifestRecoveryRequired
    /// Restore was requested but no decodable validated backup exists.
    case backupUnavailable
    /// The corrupt original cannot be safely retained (a non-regular file such
    /// as a symlink at the store path), so restore refuses rather than destroy
    /// or follow it.
    case corruptOriginalUnretainable
    /// Upserting would exceed `VPNProfileContract.maximumProfiles`.
    case profileLimitExceeded
    /// The profiles file would become larger than ``ProfileStore/load()``
    /// reads. Nothing was written.
    case profilesTooLarge
    /// The cleanup records have no room for another one, with whatever its steps
    /// may still have to say. Nothing was written.
    case cleanupRecordsFull
    /// A profile with the same identity already exists in the catalog.
    case duplicateProfileID
    /// The referenced profile is not present in the catalog.
    case profileNotFound
    /// A newer version of the app wrote the profile, with a part that is not
    /// known here. It is kept as it is and cannot be used or changed.
    case madeWithNewerVersion
    /// The stored profile is no longer the version the caller started from.
    case profileChanged
    /// Another copy of the app wrote the profiles file after it was read, with
    /// something that this version would lose. Nothing is written until the
    /// file is read again, at the next start.
    case profilesFileChanged
    /// The same during a deletion, whose record could then not be taken back:
    /// the next start finishes it, with what the other copy wrote.
    case deletionNotTakenBack
    /// A low-level file operation failed; `code` is the captured `errno`.
    case ioFailure(code: Int32)
    /// Bytes written to disk did not decode back to the intended value.
    case writeVerificationFailed
    /// A write failed and the file could not be read afterwards, so it is not
    /// known whether the change is stored. Everything that depends on that file
    /// is refused until it can be read.
    case writeOutcomeUnknown
    /// The change is in the file, but the file system did not confirm it.
    case savedNotSynced
    /// The cleanup manifest on disk could not be decoded or validated.
    case manifestCorrupt
    /// The profile is tombstoned (deletion pending), so it cannot be re-added
    /// or gain a new lease intent until its cleanup entry is removed. Only
    /// thrown while the manifest is readable: in manifest recovery tombstones
    /// are unknown and `upsert` cannot detect one.
    case profileDeletionPending
    /// Recording another lease intent would exceed the ledger bound.
    case leaseIntentLimitExceeded
    /// The operation ID is already recorded for a different profile.
    case leaseIntentConflict
}
