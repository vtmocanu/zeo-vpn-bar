import CryptoKit
import Foundation
import VPNCore

/// The observable load state of a ``ProfileStore``.
public enum LoadState: Equatable, Sendable {
    /// The catalog decoded and validated cleanly (or the store is empty).
    case ready
    /// The primary file could not be trusted; mutation is blocked and the
    /// original is preserved byte-for-byte until an explicit recovery action.
    case recovery(RecoveryReport)
}

/// Serialized, versioned, atomic persistence for the stable profile envelope,
/// plus the secret-free cleanup manifest that profile deletion advances.
///
/// Loading is strictly read-only, which is what keeps a corrupt or future-version
/// original byte-identical. Every mutation is written atomically and re-decoded
/// before it is considered durable.
public actor ProfileStore {
    private let paths: ProfileStorePaths
    private let migrators: [ProfileMigrator]
    private let writer: AtomicFileWriter

    private var loaded = false
    private var recovery: RecoveryReport?
    private var catalog = ProfileCatalog()
    private var manifest = CleanupManifest()

    /// True after an in-memory migration, until the next save preserves the
    /// pre-migration original as the backup.
    private var pendingMigrationBackup = false
    /// A corrupt original preserved by a restore, retained until discarded.
    private var pendingQuarantine: URL?

    public init(paths: ProfileStorePaths, migrators: [ProfileMigrator] = []) {
        self.init(paths: paths, migrators: migrators, writer: AtomicFileWriter())
    }

    init(paths: ProfileStorePaths, migrators: [ProfileMigrator], writer: AtomicFileWriter) {
        self.paths = paths
        self.migrators = migrators
        self.writer = writer
    }

    public var state: LoadState {
        if let recovery { return .recovery(recovery) }
        return .ready
    }

    // MARK: Loading

    /// Reads the profiles file and cleanup manifest without ever writing them.
    ///
    /// A missing profiles file (first run) yields an empty ready store. A content
    /// problem (malformed, unknown/duplicate keys, validation, future version)
    /// enters recovery. A read error other than absence (permissions, I/O, a
    /// symlink at the path) is surfaced, never treated as an empty store.
    public func load() throws {
        try loadProfiles()
        try loadManifest()
        loaded = true
    }

    private func loadProfiles() throws {
        switch try POSIXFile.read(at: paths.profilesFile, cap: ProfileStoreLimits.maximumProfilesFileBytes) {
        case .missing:
            catalog = ProfileCatalog()
            recovery = nil
        case .oversize(let fileSize):
            recovery = makeReport(.oversizeInput, byteCount: fileSize, hash: nil, version: nil)
        case .notRegularFile:
            recovery = makeReport(.unreadable, byteCount: 0, hash: nil, version: nil)
        case .data(let data):
            applyProfileData(data)
        }
    }

    private func applyProfileData(_ data: Data) {
        let hash = sha256Hex(data)
        var current = data
        var migrationSteps = 0

        while true {
            let parsed: JSONValue
            do {
                parsed = try JSONScanner.parse(current, maxDepth: ProfileStoreLimits.maximumNestingDepth)
            } catch let failure as JSONScanner.Failure {
                recovery = makeReport(mapScanner(failure), byteCount: data.count, hash: hash, version: nil)
                return
            } catch {
                recovery = makeReport(.malformedJSON, byteCount: data.count, hash: hash, version: nil)
                return
            }

            guard let version = ProfilesCodec.peekVersion(parsed) else {
                recovery = makeReport(.malformedJSON, byteCount: data.count, hash: hash, version: nil)
                return
            }

            if version == VPNProfileContract.schemaVersion {
                switch ProfilesCodec.mapV1(parsed) {
                case .success(let decoded):
                    catalog = decoded
                    recovery = nil
                    pendingMigrationBackup = migrationSteps > 0
                case .failure(let reason):
                    recovery = makeReport(reason, byteCount: data.count, hash: hash, version: version)
                }
                return
            }

            if version > VPNProfileContract.schemaVersion {
                recovery = makeReport(.schemaMismatch(found: version), byteCount: data.count, hash: hash, version: version)
                return
            }

            // Older version: run the injected migrator chain in memory.
            guard migrationSteps < migrators.count,
                  let migrator = migrators.first(where: { $0.sourceVersion == version })
            else {
                recovery = makeReport(.schemaMismatch(found: version), byteCount: data.count, hash: hash, version: version)
                return
            }
            do {
                current = try migrator.migrate(current)
            } catch {
                recovery = makeReport(.malformedJSON, byteCount: data.count, hash: hash, version: version)
                return
            }
            if current.count > ProfileStoreLimits.maximumProfilesFileBytes {
                recovery = makeReport(.oversizeInput, byteCount: data.count, hash: hash, version: version)
                return
            }
            migrationSteps += 1
        }
    }

    private func loadManifest() throws {
        switch try POSIXFile.read(at: paths.manifestFile, cap: ProfileStoreLimits.maximumManifestFileBytes) {
        case .missing:
            manifest = CleanupManifest()
        case .oversize, .notRegularFile:
            throw ProfileStoreError.manifestCorrupt
        case .data(let data):
            manifest = try CleanupManifestCodec.decode(data)
        }
    }

    // MARK: Queries

    /// The catalog with tombstoned (deletion-pending) profiles hidden.
    public func profiles() throws -> [VPNProfile] {
        try requireLoaded()
        try requireReady()
        let tombstoned = Set(manifest.entries.map(\.profileID.rawValue))
        return catalog.profiles.filter { !tombstoned.contains($0.id.rawValue) }
    }

    public func profile(id: ProfileID) throws -> VPNProfile? {
        try profiles().first { $0.id == id }
    }

    // MARK: Mutations

    /// Inserts a new profile or replaces one with the same identity, persisting
    /// atomically. Threads the profile's own identity through unchanged.
    public func upsert(_ profile: VPNProfile) throws {
        try requireLoaded()
        try requireReady()
        var next = catalog
        try next.upsert(profile)
        try persistProfiles(next)
        catalog = next
    }

    /// Deletes a profile tombstone-first: the cleanup entry is persisted (and
    /// fsynced) before the profile is removed from the catalog, so a crash
    /// between the two leaves the profile present-but-hidden and resumable.
    public func deleteProfile(id: ProfileID, cleanupSteps: [CleanupStep]) throws {
        try requireLoaded()
        try requireReady()
        guard catalog.contains(id) else { throw ProfileStoreError.profileNotFound }

        var nextManifest = manifest
        nextManifest.record(profileID: id, steps: cleanupSteps)
        try persistManifest(nextManifest)
        manifest = nextManifest

        var nextCatalog = catalog
        nextCatalog.remove(id)
        try persistProfiles(nextCatalog)
        catalog = nextCatalog
    }

    // MARK: Cleanup manifest (advanced by M6)

    /// Updates the status of one cleanup step and persists the manifest.
    public func markCleanupStep(profileID: ProfileID, index: Int, status: CleanupStepStatus) throws {
        try requireLoaded()
        var next = manifest
        guard next.markStep(profileID: profileID, index: index, status: status) else {
            throw ProfileStoreError.profileNotFound
        }
        try persistManifest(next)
        manifest = next
    }

    /// Removes a completed cleanup entry and persists the manifest.
    public func removeCleanupEntry(profileID: ProfileID) throws {
        try requireLoaded()
        var next = manifest
        next.removeEntry(profileID: profileID)
        try persistManifest(next)
        manifest = next
    }

    public func pendingCleanups() throws -> [CleanupEntry] {
        try requireLoaded()
        return manifest.pending
    }

    public func cleanupEntries() throws -> [CleanupEntry] {
        try requireLoaded()
        return manifest.entries
    }

    // MARK: Recovery actions

    /// Validates the backup, quarantines the corrupt original by copy (never
    /// move), then atomically installs the backup as the new primary.
    public func restoreFromValidatedBackup() throws {
        try requireLoaded()
        guard recovery != nil else { throw ProfileStoreError.notInRecovery }

        guard case .data(let backupData) = try POSIXFile.read(
            at: paths.profilesBackupFile,
            cap: ProfileStoreLimits.maximumProfilesFileBytes
        ) else {
            throw ProfileStoreError.backupUnavailable
        }
        guard case .success(let restored) = ProfilesCodec.decodeStrict(backupData) else {
            throw ProfileStoreError.backupUnavailable
        }

        if case .data(let corrupt) = try POSIXFile.read(
            at: paths.profilesFile,
            cap: ProfileStoreLimits.maximumProfilesFileBytes
        ) {
            let quarantine = paths.quarantineURL(timestamp: timestamp())
            try POSIXFile.ensureDirectory(paths.storeDirectory)
            try POSIXFile.writeNewFile(corrupt, to: quarantine)
            try POSIXFile.fsyncDirectory(paths.storeDirectory)
            pendingQuarantine = quarantine
        }

        pendingMigrationBackup = false
        try persistProfiles(restored)
        catalog = restored
        recovery = nil
    }

    /// Writes a structured, secret-free diagnostic report. The report never
    /// contains raw file bytes.
    public func exportDiagnostic(to url: URL) throws {
        try requireLoaded()
        guard let recovery else { throw ProfileStoreError.notInRecovery }
        let data = try JSONEncoder.canonical.encode(DiagnosticReport(recovery))
        try data.write(to: url, options: .atomic)
    }

    /// Discards a retained corrupt original: the quarantine from a prior restore
    /// if present, otherwise the corrupt primary itself (transitioning to an
    /// empty ready store as an explicit, user-driven data loss).
    public func discardCorruptOriginal() throws {
        try requireLoaded()
        if let quarantine = pendingQuarantine {
            POSIXFile.remove(quarantine)
            pendingQuarantine = nil
            return
        }
        guard recovery != nil else { throw ProfileStoreError.notInRecovery }
        POSIXFile.remove(paths.profilesFile)
        catalog = ProfileCatalog()
        recovery = nil
    }

    // MARK: Persistence

    private func persistProfiles(_ catalog: ProfileCatalog) throws {
        let data = try ProfilesCodec.encode(catalog)
        try writer.writeAtomically(
            data,
            to: paths.profilesFile,
            backup: paths.profilesBackupFile,
            directory: paths.storeDirectory,
            preserveExistingPrimaryAsBackup: pendingMigrationBackup,
            readCap: ProfileStoreLimits.maximumProfilesFileBytes,
            verify: { written in
                guard case .success(let decoded) = ProfilesCodec.decodeStrict(written), decoded == catalog else {
                    throw ProfileStoreError.writeVerificationFailed
                }
            }
        )
        pendingMigrationBackup = false
    }

    private func persistManifest(_ manifest: CleanupManifest) throws {
        let data = try CleanupManifestCodec.encode(manifest)
        try writer.writeAtomically(
            data,
            to: paths.manifestFile,
            backup: paths.manifestBackupFile,
            directory: paths.storeDirectory,
            preserveExistingPrimaryAsBackup: false,
            readCap: ProfileStoreLimits.maximumManifestFileBytes,
            verify: { written in
                guard let decoded = try? CleanupManifestCodec.decode(written), decoded == manifest else {
                    throw ProfileStoreError.writeVerificationFailed
                }
            }
        )
    }

    // MARK: Helpers

    private func requireLoaded() throws {
        guard loaded else { throw ProfileStoreError.notLoaded }
    }

    private func requireReady() throws {
        guard recovery == nil else { throw ProfileStoreError.recoveryRequired }
    }

    private func backupExists() -> Bool {
        POSIXFile.permissions(of: paths.profilesBackupFile) != nil
    }

    private func makeReport(
        _ reason: RecoveryReport.Reason,
        byteCount: Int,
        hash: String?,
        version: Int?
    ) -> RecoveryReport {
        RecoveryReport(
            reason: reason,
            backupAvailable: backupExists(),
            originalByteCount: byteCount,
            originalSHA256: hash,
            peekedSchemaVersion: version
        )
    }

    private func mapScanner(_ failure: JSONScanner.Failure) -> RecoveryReport.Reason {
        switch failure {
        case .duplicateKey: return .duplicateKeys
        case .malformed, .depthExceeded, .trailingData: return .malformedJSON
        }
    }

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func timestamp() -> String {
        "\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString.prefix(8))"
    }

    private static let nilUUID = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    /// Validates a canonical, non-nil, lowercase UUID string, used by
    /// ``OperationReference``.
    static func canonicalUUID(_ value: String) -> String? {
        guard value.utf8.count == 36, let uuid = UUID(uuidString: value), uuid != nilUUID else {
            return nil
        }
        let canonical = uuid.uuidString.lowercased()
        return value == canonical ? canonical : nil
    }
}

/// A structured, secret-free recovery diagnostic. Deliberately omits raw bytes.
private struct DiagnosticReport: Encodable {
    let reason: String
    let backupAvailable: Bool
    let originalByteCount: Int
    let originalSHA256: String?
    let peekedSchemaVersion: Int?

    init(_ report: RecoveryReport) {
        reason = DiagnosticReport.category(report.reason)
        backupAvailable = report.backupAvailable
        originalByteCount = report.originalByteCount
        originalSHA256 = report.originalSHA256
        peekedSchemaVersion = report.peekedSchemaVersion
    }

    private static func category(_ reason: RecoveryReport.Reason) -> String {
        switch reason {
        case .unreadable: return "unreadable"
        case .malformedJSON: return "malformedJSON"
        case .schemaMismatch: return "schemaMismatch"
        case .validationFailed(let kind): return "validationFailed:\(kind)"
        case .unknownKeys: return "unknownKeys"
        case .duplicateKeys: return "duplicateKeys"
        case .duplicateID: return "duplicateID"
        case .tooManyProfiles: return "tooManyProfiles"
        case .oversizeInput: return "oversizeInput"
        }
    }
}
