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
        case directorySync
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
    ///   - readCap: byte cap applied when reading the existing primary. More
    ///     `data` than that could not be read again, so it is refused before
    ///     anything is written.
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
        guard data.count <= readCap else { throw ProfileStoreError.writeVerificationFailed }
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
        try syncDirectory(directory)

        if let backup, !preserveExistingPrimaryAsBackup {
            try installFile(data, at: backup, directory: directory)
        }
    }

    /// Makes a rename in `directory` durable, as far as `fsync` promises it: the
    /// drive may still hold it in its own cache for a moment.
    func syncDirectory(_ directory: URL) throws {
        try failureHook?(.directorySync)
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
