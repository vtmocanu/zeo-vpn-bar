import Foundation

/// Transforms an older-version profiles file toward the current schema.
///
/// A migrator is invoked only for a file whose peeked `schemaVersion` equals its
/// `sourceVersion`. It rewrites the raw bytes; the loader re-parses and re-runs
/// full v1 validation on the output before accepting it, and never writes the
/// migrated result during load (migration is in-memory; persistence happens on
/// the next save, which retains the pre-migration file as the backup).
///
/// Production registers an empty chain: no shipped schema predates v1.
public protocol ProfileMigrator: Sendable {
    /// The on-disk version this migrator consumes.
    var sourceVersion: Int { get }
    /// Produces bytes at a newer version from `data`.
    func migrate(_ data: Data) throws -> Data
}
