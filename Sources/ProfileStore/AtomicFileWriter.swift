import Foundation

/// Atomically replaces a file. A fault before rename leaves the previous
/// primary intact; a fault afterward may leave the new primary installed
/// even though the write throws.
///
/// Sequence: write a fresh temp file in the same directory (0600, `O_EXCL`),
/// fsync it, decode-verify the bytes actually on disk, `rename(2)` it over the
/// primary, then fsync the directory. A validated backup is refreshed only after
/// the new primary is durable and decoded.
struct AtomicFileWriter: Sendable {
    /// Points at which an injected hook may simulate a fault, for tests.
    enum Phase: Equatable, Sendable {
        case afterTempWrite
        case beforeRename
        case afterRename
        /// Before a folder is synced once more, after a write that failed.
        case beforeSync
    }

    /// Test-only fault injection. Nil in production.
    var failureHook: (@Sendable (Phase) throws -> Void)?

    init(failureHook: (@Sendable (Phase) throws -> Void)? = nil) {
        self.failureHook = failureHook
    }

    /// Atomically installs `data` at `primary`.
    ///
    /// - Parameters:
    ///   - backup: when set, a validated backup path to maintain.
    ///   - preserveExistingPrimaryAsBackup: when true (a just-migrated store),
    ///     copy the current on-disk primary to `backup` *before* overwriting it,
    ///     preserving the pre-migration file; the backup is not refreshed again.
    ///   - readCap: byte cap applied when reading the existing primary.
    ///   - verify: re-decode check run against the bytes written to the temp
    ///     file; a throw aborts the write with the temp removed.
    func writeAtomically(
        _ data: Data,
        to primary: URL,
        backup: URL?,
        directory: URL,
        preserveExistingPrimaryAsBackup: Bool,
        readCap: Int,
        verify: (Data) throws -> Void
    ) throws {
        try POSIXFile.ensureDirectory(directory)

        if preserveExistingPrimaryAsBackup, let backup {
            if case .data(let existing) = try POSIXFile.read(at: primary, cap: readCap) {
                try installFile(existing, at: backup, directory: directory)
            }
        }

        let temp = directory.appendingPathComponent(".tmp.\(UUID().uuidString)")
        try POSIXFile.writeNewFile(data, to: temp)
        do {
            try failureHook?(.afterTempWrite)
            guard case .data(let written) = try POSIXFile.read(at: temp, cap: max(data.count, 1)) else {
                throw ProfileStoreError.writeVerificationFailed
            }
            do {
                try verify(written)
            } catch {
                throw ProfileStoreError.writeVerificationFailed
            }
            try failureHook?(.beforeRename)
            try POSIXFile.rename(from: temp, to: primary)
            try failureHook?(.afterRename)
        } catch {
            POSIXFile.remove(temp)
            throw error
        }
        try POSIXFile.fsyncDirectory(directory)

        if let backup, !preserveExistingPrimaryAsBackup {
            try installFile(data, at: backup, directory: directory)
        }
    }

    /// Makes the names in `directory` durable, for example after a write that
    /// failed behind its rename.
    func sync(_ directory: URL) throws {
        try failureHook?(.beforeSync)
        try POSIXFile.fsyncDirectory(directory)
    }

    /// Copies bytes into a same-directory location via temp + rename + dir fsync.
    private func installFile(_ data: Data, at target: URL, directory: URL) throws {
        let temp = directory.appendingPathComponent(".tmp.\(UUID().uuidString)")
        try POSIXFile.writeNewFile(data, to: temp)
        do {
            try POSIXFile.rename(from: temp, to: target)
        } catch {
            POSIXFile.remove(temp)
            throw error
        }
        try POSIXFile.fsyncDirectory(directory)
    }
}
