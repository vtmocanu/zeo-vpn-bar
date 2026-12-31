import CryptoKit
import Foundation
import StrictJSON
import VPNCore

/// The observable load state of a ``ProfileStore``.
public enum LoadState: Equatable, Sendable {
    /// The catalog decoded and validated cleanly (or the store is empty).
    case ready
    /// The primary file could not be trusted; mutation is blocked and the
    /// original is preserved byte-for-byte until an explicit recovery action.
    case recovery(RecoveryReport)
}

/// The observable state of the cleanup manifest, tracked independently of the
/// profiles file so a corrupt manifest never blocks access to healthy profiles.
public enum ManifestState: Equatable, Sendable {
    case ready
    /// The manifest on disk could not be decoded; it is preserved byte-for-byte
    /// and cleanup operations are blocked until restore or discard.
    case recovery
}

/// One answer about the listed profiles. Every change of the store makes a
/// higher revision, so of two answers the one with the lower is out of date.
public struct ProfileListing: Sendable {
    public let revision: UInt64
    public let result: Result<[VPNProfile], ProfileStoreError>
    /// The profiles that only a newer version can use. They are kept as they
    /// are. Empty when `result` is a failure.
    public var newer: [NewerProfile] = []
}

/// Serialized, versioned, atomic persistence for the stable profile envelope,
/// plus the secret-free cleanup manifest that profile deletion advances.
///
/// Loading is strictly read-only, which is what keeps a corrupt or future-version
/// original byte-identical. Every mutation is written atomically and re-decoded
/// before it is considered durable.
public actor ProfileStore {
    let paths: ProfileStorePaths
    /// Only in a build that stores OpenVPN profiles.
    public nonisolated let presence: OpenVPNPresence?
    private let migrators: [ProfileMigrator]
    let writer: AtomicFileWriter

    private var loaded = false { didSet { revision &+= 1 } }
    private var recovery: RecoveryReport? { didSet { revision &+= 1 } }
    private(set) var catalog = ProfileCatalog() { didSet { revision &+= 1 } }
    private(set) var manifest = CleanupManifest() { didSet { revision &+= 1 } }
    /// Advanced by every change of what ``listing()`` answers from.
    private var revision: UInt64 = 0
    private var profilesWrite = WriteTracker<ProfileCatalog>() { didSet { revision &+= 1 } }
    private var manifestWrite = WriteTracker<CleanupManifest>() { didSet { revision &+= 1 } }
    /// The last ``update(_:_:)`` if it ended with `savedNotSynced`.
    private var unconfirmedUpdate: (expected: VPNProfile, written: VPNProfile)?
    /// See ``endUse()``.
    private var closed = false
    /// True when the manifest on disk failed to decode; the corrupt file is kept
    /// byte-identical and the in-memory manifest stays empty until recovery.
    private var manifestCorrupt = false

    /// See ``requireWritable()``.
    private var isReadUnderLock = false

    /// The local preferences as last read or written.
    var localPreferencesFile = LocalPreferencesFile.missing

    /// Validates a PKCS#12 file before it is imported.
    let identityValidator: any ClientIdentityValidating
    /// Writes the display details of an imported identity.
    let detailsStorage: ClientIdentityDetailsStorage
    /// Identities imported in this session that no saved profile references
    /// yet. The unreferenced-identity sweep keeps them, so an import survives
    /// until the profile that uses it is saved. A later session no longer
    /// protects them.
    var unsavedImports: Set<ClientIdentityID> = []

    /// The file as it was before an in-memory migration, until the next save
    /// preserves it as the backup.
    private var migratedOriginal: Data?
    /// A corrupt original preserved by a restore, retained until discarded.
    private var pendingQuarantine: URL?
    /// A corrupt manifest preserved by a manifest restore, retained until
    /// discarded.
    private var pendingManifestQuarantine: URL?

    public init(
        paths: ProfileStorePaths,
        migrators: [ProfileMigrator] = [],
        identityCheck: ClientIdentityCheck = .inProcess,
        presence: OpenVPNPresence? = nil
    ) {
        self.init(paths: paths, migrators: migrators, writer: AtomicFileWriter(), identityValidator: identityCheck.validator, presence: presence)
    }

    init(
        paths: ProfileStorePaths,
        migrators: [ProfileMigrator],
        writer: AtomicFileWriter,
        identityValidator: any ClientIdentityValidating = SystemClientIdentityValidator(),
        detailsStorage: ClientIdentityDetailsStorage = ClientIdentityDetailsStorage(),
        presence: OpenVPNPresence? = nil
    ) {
        self.paths = paths
        self.presence = presence
        self.migrators = migrators
        self.writer = writer
        self.identityValidator = identityValidator
        self.detailsStorage = detailsStorage
    }

    public var state: LoadState {
        if let recovery { return .recovery(recovery) }
        return .ready
    }

    public var manifestState: ManifestState {
        manifestCorrupt ? .recovery : .ready
    }

    /// Whether a restore in this session kept a corrupt profiles file that
    /// ``discardCorruptOriginal()`` would remove.
    public var hasRetainedCorruptProfiles: Bool {
        pendingQuarantine != nil
    }

    /// Whether a manifest restore in this session kept a corrupt manifest
    /// that ``discardRetainedCorruptManifest()`` would remove.
    public var hasRetainedCorruptManifest: Bool {
        pendingManifestQuarantine != nil
    }

    // MARK: Loading

    /// Reads the profiles file and cleanup manifest without ever writing them.
    ///
    /// A missing profiles file (first run) yields an empty ready store. A content
    /// problem (malformed, unknown/duplicate keys, validation, future version)
    /// enters recovery. A read error other than absence (permissions, I/O, a
    /// symlink at the path) is surfaced, never treated as an empty store.
    ///
    /// The manifest is loaded independently: a corrupt manifest sets the manifest
    /// into recovery without blocking access to healthy profiles. The local
    /// preferences are read even when this throws. While another copy of the app
    /// removes keys it throws, because what is read then could bring back a
    /// profile without its keys; see ``waitForOtherCopies()``.
    public func load() throws {
        guard !closed else { throw ProfileStoreError.notLoaded }
        loadLocalPreferences()
        let answer = presence?.announce()
        guard answer != .busy else { throw ProfileStoreError.ioFailure(code: EWOULDBLOCK) }
        isReadUnderLock = answer == .announced
        try loadProfiles()
        loadManifest()
        loaded = true
    }

    private func loadProfiles() throws {
        applyProfiles(try readProfilesFile())
    }

    private func readProfilesFile() throws -> POSIXFile.ReadOutcome {
        try POSIXFile.read(at: paths.profilesFile, cap: ProfileStoreLimits.maximumProfilesFileBytes)
    }

    /// Nothing is known about whether the files are durable: an earlier run may
    /// have written or removed one right before it ended. On the first run there
    /// is not even a folder.
    private func unconfirmed<Value>() -> WriteTracker<Value> {
        WriteTracker(needsSync: FileManager.default.fileExists(atPath: paths.storeDirectory.path))
    }

    private func applyProfiles(_ found: POSIXFile.ReadOutcome) {
        // From here on the catalog is the one in the file, or the store is in
        // recovery. After a read that fails, a failed write stays unconfirmed.
        defer {
            profilesWrite = unconfirmed()
            unconfirmedUpdate = nil
        }
        switch found {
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
                    migratedOriginal = migrationSteps > 0 ? data : nil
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

    /// Loads the manifest into memory without ever writing it. A corrupt or
    /// unreadable manifest sets `manifestCorrupt` (recovery) with the on-disk
    /// bytes left byte-identical; it never fails the whole store.
    private func loadManifest() {
        do {
            applyManifest(try readManifestFile())
        } catch {
            manifestWrite = WriteTracker()
            manifest = CleanupManifest()
            manifestCorrupt = true
        }
    }

    private func readManifestFile() throws -> POSIXFile.ReadOutcome {
        try POSIXFile.read(at: paths.manifestFile, cap: ProfileStoreLimits.maximumManifestFileBytes)
    }

    private func applyManifest(_ outcome: POSIXFile.ReadOutcome) {
        manifestWrite = unconfirmed()
        switch outcome {
        case .missing:
            manifest = CleanupManifest()
            manifestCorrupt = false
        case .oversize, .notRegularFile:
            manifest = CleanupManifest()
            manifestCorrupt = true
        case .data(let data):
            if let decoded = try? CleanupManifestCodec.decode(data) {
                manifest = decoded
                manifestCorrupt = false
            } else {
                manifest = CleanupManifest()
                manifestCorrupt = true
            }
        }
    }

    // MARK: Queries

    /// The catalog with tombstoned (deletion-pending) profiles hidden.
    public func profiles() throws -> [VPNProfile] {
        try requireLoaded()
        try requireReady()
        try confirmLastWrite()
        try resolveManifestWrite()
        return catalog.profiles.filter { !manifest.isTombstoned($0.id) }
    }

    /// The IDs of all profiles that are not pending deletion, also of those that
    /// only a newer version can use. Whatever removes things of deleted profiles
    /// must ask here: a profile that ``profiles()`` leaves out may still exist.
    public func existingProfileIDs() throws -> Set<ProfileID> {
        _ = try profiles()
        return catalog.ids.filter { !manifest.isTombstoned($0) }
    }

    /// Those of `profiles` that were deleted. None while the profile file is
    /// missing or is not the one that was loaded or saved last: the right one may
    /// come back, and what belongs to its profiles would be gone. Throws while the
    /// deletion is not durable: a crash could still bring the profile back.
    public func deletedProfileIDs(among profiles: Set<ProfileID>) throws -> Set<ProfileID> {
        let existing = try existingProfileIDs()
        try syncProfiles()
        try syncCleanupRecords()
        return isProfilesFileCurrent() ? profiles.subtracting(existing) : []
    }

    /// What ``profiles()`` answers, or why that is not known to be what is
    /// stored, with the order of this answer among the others.
    public func listing() -> ProfileListing {
        let result: Result<[VPNProfile], ProfileStoreError>
        var newer: [NewerProfile] = []
        do {
            // First, because it can change the catalog.
            try confirmLastWrite()
            result = .success(try profiles())
            newer = catalog.newer.filter { !manifest.isTombstoned($0.id) }
        } catch let error as ProfileStoreError {
            result = .failure(error)
        } catch {
            result = .failure(.writeVerificationFailed)
        }
        return ProfileListing(revision: revision, result: result, newer: newer)
    }

    public func profile(id: ProfileID) throws -> VPNProfile? {
        try profiles().first { $0.id == id }
    }

    // MARK: Mutations

    /// Inserts a new profile or replaces one with the same identity, persisting
    /// atomically. Threads the profile's own identity through unchanged.
    ///
    /// A tombstoned ID is refused: completing its cleanup would otherwise remove
    /// the re-added profile and purge its credentials. The check reads the
    /// in-memory manifest, so it is NOT enforced while the manifest is in
    /// recovery (tombstones are unknown until restore): a re-add then, followed
    /// by restoring the manifest, lets that cleanup remove the re-added profile.
    /// Callers must not re-add or reuse a profile ID in that state (an M7
    /// constraint; nothing in M6 re-adds an ID).
    public func upsert(_ profile: VPNProfile) throws {
        try requireLoaded()
        try requireReady()
        try confirmLastWrite()
        try requireWritable()
        try resolveManifestWrite()
        guard !manifest.isTombstoned(profile.id) else { throw ProfileStoreError.profileDeletionPending }
        var next = catalog
        try next.upsert(profile)
        try persistProfiles(next)
        if let identity = profile.clientIdentityID {
            unsavedImports.remove(identity)
        }
    }

    /// Changes a stored profile only if it is still `expected`, apart from its
    /// name; otherwise throws `profileChanged` and writes nothing. `change`
    /// gets the stored version, in the same step that writes the result.
    public func update(
        _ expected: VPNProfile, _ change: @Sendable (VPNProfile) throws -> VPNProfile
    ) throws -> VPNProfile {
        try requireLoaded()
        try requireReady()
        try confirmLastWrite()
        try requireWritable()
        try catalog.requireKnown(expected.id)
        guard let stored = catalog.profiles.first(where: { $0.id == expected.id }) else { throw ProfileStoreError.profileNotFound }
        // The same change again, after it was written but not confirmed.
        if let last = unconfirmedUpdate, last.expected == expected, last.written == stored, try change(stored) == stored {
            try resolveManifestWrite()
            guard !manifest.isTombstoned(stored.id) else { throw ProfileStoreError.profileDeletionPending }
            try syncProfiles()
            unconfirmedUpdate = nil
            return stored
        }
        guard stored.hasSameSettings(as: expected) else { throw ProfileStoreError.profileChanged }
        let changed = try change(stored)
        guard changed.id == stored.id else { throw ProfileStoreError.profileChanged }
        do { try upsert(changed) } catch ProfileStoreError.savedNotSynced {
            unconfirmedUpdate = (expected, changed)
            throw ProfileStoreError.savedNotSynced
        }
        return changed
    }

    /// Changes only the name of a profile, on what is stored now. Both stores
    /// must be ready, so a pending deletion is always known. `admit` gets the
    /// profiles listed at that moment, right before the write; if it says no or
    /// throws, nothing is written, and after a no the result is nil.
    public func rename(
        _ id: ProfileID, to displayName: String, admit: @Sendable ([VPNProfile]) throws -> Bool
    ) throws -> VPNProfile? {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try confirmLastWrite()
        try requireWritable()
        guard !manifest.isTombstoned(id) else { throw ProfileStoreError.profileDeletionPending }
        try catalog.requireKnown(id)
        guard let stored = catalog.profiles.first(where: { $0.id == id }) else { throw ProfileStoreError.profileNotFound }
        let renamed = try stored.renamed(to: displayName)
        var next = catalog
        try next.upsert(renamed)
        let before = try primaryBytes()
        guard try admit(profiles()) else { return nil }
        // Any failure is reported, also one after the new name is in place.
        if case .failure(let failure) = try installProfiles(next, over: before) { throw failure.cause }
        return renamed
    }

    /// Saves a profile that has parts elsewhere, so the caller must know what
    /// became of it. After `savedNotSynced` it is in the file, after
    /// `writeOutcomeUnknown` it may be. After any other error it is not.
    func publish(_ profile: VPNProfile) throws {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try confirmLastWrite()
        try requireWritable()
        try resolveManifestWrite()
        guard !manifest.isTombstoned(profile.id) else { throw ProfileStoreError.profileDeletionPending }
        var next = catalog
        try next.upsert(profile)
        try persistProfiles(next)
    }

    /// Whether the profile file is there, can be read and holds exactly the
    /// profiles in memory, also those of a newer version. Another program can
    /// have replaced it since.
    func isProfilesFileCurrent() -> Bool {
        guard let data = try? primaryBytes(), case .success(let stored) = ProfilesCodec.decodeStrict(data) else { return false }
        return stored == catalog
    }

    /// The backup's profiles, also those of a newer version, or nil when it
    /// cannot be read. Without a backup there are none.
    func backupProfileIDs() -> Set<ProfileID>? { profileIDs(in: paths.profilesBackupFile) }

    /// The same for either file, as it is now.
    func profileIDs(in file: URL) -> Set<ProfileID>? {
        switch try? POSIXFile.read(at: file, cap: ProfileStoreLimits.maximumProfilesFileBytes) {
        case .missing?: return []
        case .data(let data)?:
            guard case .success(let stored) = ProfilesCodec.decodeStrict(data) else { return nil }
            return stored.ids
        case .oversize?, .notRegularFile?, nil: return nil
        }
    }

    /// Finds out which file a failed write left behind, if that is still open.
    /// Throws while it cannot tell; until then nothing may be written, because
    /// it would be based on a catalog that may not be the stored one.
    /// Returns whether it was the new one.
    @discardableResult
    private func confirmLastWrite() throws -> Bool {
        guard profilesWrite.open != nil, let written = try profilesWrite.resolve({ try primaryBytes() }) else { return false }
        catalog = written
        // The file from before the migration is already in the backup.
        migratedOriginal = nil
        return true
    }

    /// The same for the cleanup manifest.
    @discardableResult
    private func resolveManifestWrite() throws -> Bool {
        guard manifestWrite.open != nil, let written = try manifestWrite.resolve({ try manifestBytes() }) else { return false }
        manifest = written
        return true
    }

    /// Makes a profiles file that is in place durable. Nothing that the version
    /// before it still needs may be removed until this has succeeded.
    func syncProfiles() throws {
        try confirmLastWrite()
        guard profilesWrite.needsSync else { return }
        try profilesWrite.confirm { try writer.syncDirectory(paths.storeDirectory) }
    }

    /// Makes the cleanup records durable. A recorded deletion may remove
    /// credentials only after this has succeeded.
    public func syncCleanupRecords() throws {
        try requireLoaded()
        try requireManifestReady()
        guard manifestWrite.needsSync else { return }
        try manifestWrite.confirm { try writer.syncDirectory(paths.storeDirectory) }
    }

    /// Before a recorded deletion removes anything. It has to be able to remove
    /// the profile as well, if a crash left it in the file.
    public func prepareCleanup() throws {
        try requireLoaded()
        try requireManifestReady()
        try confirmLastWrite()
        try requireWritable()
        try syncCleanupRecords()
    }

    private func primaryBytes() throws -> Data? {
        try bytes(of: paths.profilesFile, cap: ProfileStoreLimits.maximumProfilesFileBytes)
    }

    private func manifestBytes() throws -> Data? {
        try bytes(of: paths.manifestFile, cap: ProfileStoreLimits.maximumManifestFileBytes)
    }

    private func bytes(of file: URL, cap: Int) throws -> Data? {
        switch try POSIXFile.read(at: file, cap: cap) {
        case .missing: return nil
        case .data(let data): return data
        case .oversize, .notRegularFile: throw ProfileStoreError.writeVerificationFailed
        }
    }

    /// Deletes a profile tombstone-first: the cleanup entry is persisted (and
    /// fsynced) before the profile is removed from the catalog, so a crash
    /// between the two leaves the profile present-but-hidden and resumable.
    public func deleteProfile(id: ProfileID, cleanupSteps: [CleanupStep]) throws {
        try whileNoOtherCopyImports(id) { try deleteNow(id: id, cleanupSteps: cleanupSteps) }
    }

    /// Refuses with `EWOULDBLOCK` while another copy imports, if this is an
    /// OpenVPN profile.
    private func whileNoOtherCopyImports(_ id: ProfileID, _ body: () throws -> Void) throws {
        guard let presence, catalog.profiles.contains(where: { $0.id == id && $0.backend == .openVPN }) else { return try body() }
        guard try presence.whileNoOtherCopyImports(body) != nil else { throw ProfileStoreError.ioFailure(code: EWOULDBLOCK) }
    }

    private func deleteNow(id: ProfileID, cleanupSteps: [CleanupStep]) throws {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try confirmLastWrite()
        try requireWritable()
        guard catalog.contains(id) else { throw ProfileStoreError.profileNotFound }
        // Before the record: once that exists, the sign-in and the approval go,
        // also when the profile itself could then not be removed. A folder in the
        // file's place is not from another copy: the deletion is recorded, and
        // finished once the file can be written.
        if !POSIXFile.isDirectory(paths.profilesFile) { try requireSameNewerProfiles() }
        var nextCatalog = catalog
        nextCatalog.remove(id)
        _ = try Self.encoded(nextCatalog)

        let before = manifest
        var nextManifest = manifest
        nextManifest.record(profileID: id, steps: cleanupSteps)
        try Self.requireRoom(for: nextManifest)
        try persistManifest(nextManifest)

        do { try persistProfiles(nextCatalog) } catch {
            // Written by another copy since the look above: the record goes
            // again, or its steps would remove what that profile still needs.
            // If it cannot go, the next start finishes this deletion, as after
            // a crash; the caller must not run its steps now.
            do { try requireSameNewerProfiles() } catch ProfileStoreError.profilesFileChanged {
                do { try persistManifest(before) }
                catch ProfileStoreError.savedNotSynced {} // The record is gone from the file.
                catch { throw ProfileStoreError.deletionNotTakenBack }
                throw ProfileStoreError.profilesFileChanged
            }
            throw error
        }
    }

    // MARK: Cleanup manifest (advanced by M6)

    /// Updates the status of one cleanup step and persists the manifest.
    public func markCleanupStep(profileID: ProfileID, index: Int, status: CleanupStepStatus) throws {
        try requireLoaded()
        try requireManifestReady()
        var next = manifest
        guard next.markStep(profileID: profileID, index: index, status: status) else {
            throw ProfileStoreError.profileNotFound
        }
        try persistManifest(next)
    }

    /// Completes a cleanup entry. This is the tombstone-first completion side:
    /// if the profile is still present in the catalog (a crash left it after the
    /// tombstone but before catalog removal), it is removed and `profiles.json`
    /// is persisted BEFORE the tombstone is cleared, so a crash can never
    /// resurrect a deleted profile.
    public func removeCleanupEntry(profileID: ProfileID) throws {
        try whileNoOtherCopyImports(profileID) { try removeEntryNow(profileID: profileID) }
    }

    private func removeEntryNow(profileID: ProfileID) throws {
        try requireLoaded()
        try requireManifestReady()
        try confirmLastWrite()
        try requireWritable()
        if catalog.contains(profileID) {
            var nextCatalog = catalog
            nextCatalog.remove(profileID)
            try persistProfiles(nextCatalog)
        }
        // Also when an earlier call removed the profile but could not confirm it.
        try syncProfiles()
        var next = manifest
        next.removeEntry(profileID: profileID)
        try persistManifest(next)
    }

    public func pendingCleanups() throws -> [CleanupEntry] {
        try requireLoaded()
        try requireManifestReady()
        return manifest.pending
    }

    public func cleanupEntries() throws -> [CleanupEntry] {
        try requireLoaded()
        try requireManifestReady()
        return manifest.entries
    }

    // MARK: Live-lease ledger (M6 write-ahead)

    /// Durably records a helper lease create intent BEFORE the create is sent.
    /// Throws after every failed write, also if the record is in the file.
    ///
    /// Requires the profile to exist and not be tombstoned. Idempotent for an
    /// identical pair; an operation ID already recorded for another profile is
    /// refused, as is exceeding the ledger bound.
    public func recordLeaseIntent(profileID: ProfileID, operation: OperationReference) throws {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        guard !manifest.isTombstoned(profileID) else { throw ProfileStoreError.profileDeletionPending }
        guard catalog.contains(profileID) else { throw ProfileStoreError.profileNotFound }
        try catalog.requireKnown(profileID)
        let intent = LeaseIntent(profileID: profileID, operation: operation)
        if manifest.leaseIntents.contains(intent) { return try syncCleanupRecords() }
        guard manifest.leaseIntents.count < ManifestContract.maximumLeaseIntents else {
            throw ProfileStoreError.leaseIntentLimitExceeded
        }
        var next = manifest
        guard next.recordIntent(intent) else { throw ProfileStoreError.leaseIntentConflict }
        try Self.requireRoom(for: next)
        if case .failure(let failure) = try installManifest(next) { throw failure.cause }
    }

    /// Clears a lease intent after the runtime confirmed the lease is gone.
    /// Idempotent, and allowed for a tombstoned profile so its intents stay
    /// recoverable until their cleanup steps complete.
    public func clearLeaseIntent(profileID: ProfileID, operation: OperationReference) throws {
        try requireLoaded()
        try requireManifestReady()
        let intent = LeaseIntent(profileID: profileID, operation: operation)
        guard manifest.leaseIntents.contains(intent) else { return try syncCleanupRecords() }
        var next = manifest
        next.clearIntent(intent)
        try persistManifest(next)
    }

    /// Every outstanding lease intent, for live and tombstoned profiles alike.
    public func leaseIntents() throws -> [LeaseIntent] {
        try requireLoaded()
        try requireManifestReady()
        return manifest.leaseIntents
    }

    // MARK: Manifest recovery

    /// Restores the cleanup manifest from its validated backup: quarantines the
    /// corrupt manifest by copy (never move), then atomically installs the
    /// backup and clears manifest recovery. The copy is retained until
    /// ``discardRetainedCorruptManifest()`` in the same session.
    public func restoreManifestFromBackup() throws {
        try requireLoaded()
        guard manifestCorrupt else { throw ProfileStoreError.notInRecovery }
        // What is kept aside below is exactly what was found damaged here.
        let damaged = try readCorruptManifestAgain()
        guard manifestCorrupt else { return }
        guard case .data(let backupData) = try POSIXFile.read(
            at: paths.manifestBackupFile,
            cap: ProfileStoreLimits.maximumManifestFileBytes
        ), let restored = try? CleanupManifestCodec.decode(backupData) else {
            throw ProfileStoreError.backupUnavailable
        }

        switch damaged {
        case .data(let corrupt):
            let quarantine = paths.manifestQuarantineURL(timestamp: timestamp())
            try POSIXFile.ensureDirectory(paths.storeDirectory)
            try POSIXFile.writeNewFile(corrupt, to: quarantine)
            try POSIXFile.fsyncDirectory(paths.storeDirectory)
            pendingManifestQuarantine = quarantine
        case .oversize:
            let quarantine = paths.manifestQuarantineURL(timestamp: timestamp())
            try POSIXFile.ensureDirectory(paths.storeDirectory)
            try POSIXFile.copyFile(from: paths.manifestFile, to: quarantine)
            try POSIXFile.fsyncDirectory(paths.storeDirectory)
            pendingManifestQuarantine = quarantine
        case .notRegularFile:
            throw ProfileStoreError.corruptOriginalUnretainable
        case .missing:
            break
        }

        do {
            try writeManifest(restored, over: damaged)
        } catch {
            // It can fail after the good file is in place.
            try? readCorruptManifestAgain()
            guard manifestCorrupt else { return }
            throw error
        }
        manifestWrite.wrote()
        manifest = restored
        manifestCorrupt = false
    }

    /// The file may be good by now. Throws while it cannot be read. One that is
    /// gone is not a good one, so recovery goes on.
    @discardableResult
    private func readCorruptManifestAgain() throws -> POSIXFile.ReadOutcome {
        let outcome = try readManifestFile()
        if case .missing = outcome { return outcome }
        applyManifest(outcome)
        return outcome
    }

    /// The same for the profiles.
    @discardableResult
    private func readCorruptProfilesAgain() throws -> POSIXFile.ReadOutcome {
        let found = try readProfilesFile()
        if case .missing = found { return found }
        applyProfiles(found)
        return found
    }

    /// Removes the corrupt manifest copy retained by a restore in this
    /// session. Throws `notInRecovery` when no copy is held; a copy left by an
    /// earlier session has no handle here. A failed unlink throws
    /// `ioFailure` and keeps the handle so the removal can be retried.
    public func discardRetainedCorruptManifest() throws {
        try requireLoaded()
        guard let quarantine = pendingManifestQuarantine else { throw ProfileStoreError.notInRecovery }
        try POSIXFile.removeIfPresent(quarantine)
        pendingManifestQuarantine = nil
    }

    /// Discards a corrupt cleanup manifest, resetting it to empty. This is
    /// destructive: every pending deletion's remaining cleanup steps (including
    /// credential sweeps) and every live-lease intent recorded in it are lost.
    /// The file is read again first: a good one is used and never removed.
    public func discardCorruptManifest() throws {
        try requireLoaded()
        guard manifestCorrupt else { throw ProfileStoreError.notInRecovery }
        try readCorruptManifestAgain()
        guard manifestCorrupt else { throw ProfileStoreError.notInRecovery }
        try POSIXFile.removeIfPresent(paths.manifestFile)
        manifestWrite = WriteTracker(needsSync: true)
        manifest = CleanupManifest()
        manifestCorrupt = false
    }

    // MARK: Recovery actions

    /// Restores the profiles, after every VPN's checks were cleared from the
    /// file of `checks` and that was confirmed: a restore can bring back the ID
    /// of a deleted profile. This Mac's checks are kept. If the restore fails
    /// after that, the VPNs' checks stay cleared.
    public func restoreFromValidatedBackup(clearing checks: CheckStore) async throws {
        try requireLoaded()
        if recovery != nil {
            try readCorruptProfilesAgain()
            guard recovery != nil else { return }
        }
        _ = try validatedBackup()
        try await checks.beginRestore(of: paths)
        do {
            // It looks at everything again: the store was free meanwhile.
            try installValidatedBackup()
        } catch {
            await checks.endRestore()
            throw error
        }
        await checks.endRestore()
    }

    private func validatedBackup() throws -> ProfileCatalog {
        guard recovery != nil else { throw ProfileStoreError.notInRecovery }
        guard let restored = try restorableBackup() else { throw ProfileStoreError.backupUnavailable }
        return restored
    }

    /// Nil also for one that could not be written: names are normalized when
    /// they are read, which can make the file larger than it was.
    private func restorableBackup() throws -> ProfileCatalog? {
        guard case .data(let data) = try POSIXFile.read(
            at: paths.profilesBackupFile,
            cap: ProfileStoreLimits.maximumProfilesFileBytes
        ), case .success(let catalog) = ProfilesCodec.decodeStrict(data), (try? Self.encoded(catalog)) != nil else { return nil }
        return catalog
    }

    /// Validates the backup, clears every automatic flag in the local
    /// preferences, quarantines the corrupt original by copy (never move), then
    /// atomically installs the backup as the new primary. If the flags cannot be
    /// cleared and confirmed, the profile files are not touched.
    private func installValidatedBackup() throws {
        try requireLoaded()
        if recovery != nil {
            try readCorruptProfilesAgain()
            guard recovery != nil else { return }
        }
        let restored = try validatedBackup()
        try clearAutomaticActionsForRestore()
        // What is kept aside below is exactly what was found damaged here.
        let damaged = try readCorruptProfilesAgain()
        guard recovery != nil else { return }

        // Retain the corrupt original (never move) before it is overwritten,
        // including when it is oversized (copied uncapped) so byte-retention
        // holds on the restore path too. A non-regular file (e.g. a symlink)
        // cannot be safely retained, so restore refuses rather than destroy it.
        switch damaged {
        case .data(let corrupt):
            let quarantine = paths.quarantineURL(timestamp: timestamp())
            try POSIXFile.ensureDirectory(paths.storeDirectory)
            try POSIXFile.writeNewFile(corrupt, to: quarantine)
            try POSIXFile.fsyncDirectory(paths.storeDirectory)
            pendingQuarantine = quarantine
        case .oversize:
            let quarantine = paths.quarantineURL(timestamp: timestamp())
            try POSIXFile.ensureDirectory(paths.storeDirectory)
            try POSIXFile.copyFile(from: paths.profilesFile, to: quarantine)
            try POSIXFile.fsyncDirectory(paths.storeDirectory)
            pendingQuarantine = quarantine
        case .notRegularFile:
            throw ProfileStoreError.corruptOriginalUnretainable
        case .missing:
            break
        }

        migratedOriginal = nil
        do {
            try writeProfiles(restored, over: damaged)
        } catch {
            // It can fail after the good file is in place.
            try? readCorruptProfilesAgain()
            guard recovery != nil else { return }
            throw error
        }
        profilesWrite.wrote()
        catalog = restored
        recovery = nil
    }

    /// Writes a structured, secret-free diagnostic report. The report never
    /// contains raw file bytes.
    public func exportDiagnostic(to url: URL) throws {
        try requireLoaded()
        guard let recovery else { throw ProfileStoreError.notInRecovery }
        let data = try JSONEncoder.canonical.encode(DiagnosticReport(recovery))
        try writeSecureFile(data, to: url)
    }

    /// Discards a retained corrupt original: the quarantine from a prior restore
    /// if present, otherwise the corrupt primary itself (transitioning to an
    /// empty ready store as an explicit, user-driven data loss). The primary is
    /// read again first: a good one is used and never removed. A failed read or
    /// unlink throws `ioFailure` and removes nothing.
    public func discardCorruptOriginal() throws {
        try requireLoaded()
        if let quarantine = pendingQuarantine {
            try POSIXFile.removeIfPresent(quarantine)
            pendingQuarantine = nil
            return
        }
        guard recovery != nil else { throw ProfileStoreError.notInRecovery }
        try readCorruptProfilesAgain()
        guard recovery != nil else { throw ProfileStoreError.notInRecovery }
        try POSIXFile.removeIfPresent(paths.profilesFile)
        migratedOriginal = nil
        profilesWrite = WriteTracker(needsSync: true)
        catalog = ProfileCatalog()
        recovery = nil
    }

    // MARK: Persistence

    /// A write that threw.
    private struct WriteFailure: Error {
        enum Outcome { case notStored, notSynced, unknown }
        let cause: any Error
        /// Nil if the change is stored after all: only a later step failed,
        /// such as the copy to the backup.
        let outcome: Outcome?

        /// For a caller that asks only whether the change is stored.
        func throwUnlessStored() throws {
            switch outcome {
            case nil: return
            case .notStored: throw cause
            case .notSynced: throw ProfileStoreError.savedNotSynced
            case .unknown: throw ProfileStoreError.writeOutcomeUnknown
            }
        }
    }

    private func persistProfiles(_ next: ProfileCatalog) throws {
        if case .failure(let failure) = try installProfiles(next, over: primaryBytes()) { try failure.throwUnlessStored() }
    }

    private func persistManifest(_ next: CleanupManifest) throws {
        if case .failure(let failure) = try installManifest(next) { try failure.throwUnlessStored() }
    }

    /// Refuses with `profilesFileChanged` when the file has other profiles of a newer
    /// version than the catalog, or cannot be read as one: another copy of the
    /// app may have written it since it was read, and what this version does not
    /// understand would be lost. A file that is gone has nothing to lose, and
    /// the one that was migrated here is kept as the backup.
    func requireSameNewerProfiles() throws { try requireSameNewerProfiles(in: primaryBytes()) }

    private func requireSameNewerProfiles(in file: Data?) throws {
        guard let file, file != migratedOriginal else { return }
        guard case .success(let stored) = ProfilesCodec.decodeStrict(file), stored.newer == catalog.newer else {
            throw ProfileStoreError.profilesFileChanged
        }
    }

    /// Before a record is added: every step must still be able to say how it
    /// ended, or the cleanup could not finish.
    private static func requireRoom(for manifest: CleanupManifest) throws {
        guard try CleanupManifestCodec.encode(manifest.atItsLargest).count <= ProfileStoreLimits.maximumManifestFileBytes else {
            throw ProfileStoreError.cleanupRecordsFull
        }
    }

    /// The bytes of a profiles file. Throws `profilesTooLarge` for more than
    /// can be read again.
    private static func encoded(_ catalog: ProfileCatalog) throws -> Data {
        let data = try ProfilesCodec.encode(catalog)
        guard data.count <= ProfileStoreLimits.maximumProfilesFileBytes else { throw ProfileStoreError.profilesTooLarge }
        return data
    }

    /// Writes the catalog; afterwards the one in memory is the one in the file,
    /// or the write stays open in ``profilesWrite``. `before` is what the file
    /// holds now.
    private func installProfiles(_ next: ProfileCatalog, over before: Data?) throws -> Result<Void, WriteFailure> {
        try requireSameNewerProfiles(in: before)
        let attempt = WriteTracker.Attempt(before: before, after: try Self.encoded(next), value: next)
        // Not after a refusal, which changes nothing.
        unconfirmedUpdate = nil
        do {
            try writeProfiles(next, checksNewerProfiles: true)
            catalog = next
            profilesWrite.wrote()
            return .success(())
        } catch {
            profilesWrite.failed(attempt)
            return .failure(Self.failure(error, isInPlace: { try confirmLastWrite() }, sync: { try syncProfiles() }))
        }
    }

    private func installManifest(_ next: CleanupManifest) throws -> Result<Void, WriteFailure> {
        let attempt = WriteTracker.Attempt(before: try manifestBytes(), after: try CleanupManifestCodec.encode(next), value: next)
        do {
            try writeManifest(next)
            manifest = next
            manifestWrite.wrote()
            return .success(())
        } catch {
            manifestWrite.failed(attempt)
            return .failure(Self.failure(error, isInPlace: { try resolveManifestWrite() }, sync: { try syncCleanupRecords() }))
        }
    }

    private static func failure(_ cause: any Error, isInPlace: () throws -> Bool, sync: () throws -> Void) -> WriteFailure {
        do {
            guard try isInPlace() else { return WriteFailure(cause: cause, outcome: .notStored) }
        } catch {
            return WriteFailure(cause: cause, outcome: .unknown)
        }
        do { try sync() } catch { return WriteFailure(cause: cause, outcome: .notSynced) }
        return WriteFailure(cause: cause, outcome: nil)
    }

    /// With `damaged`, fails if the file holds something else just before it is
    /// replaced: another copy of the app, or a person, may have repaired it.
    /// With `checksNewerProfiles`, the file is looked at once more at that moment.
    private func writeProfiles(
        _ catalog: ProfileCatalog, over damaged: POSIXFile.ReadOutcome? = nil, checksNewerProfiles: Bool = false
    ) throws {
        let data = try Self.encoded(catalog)
        try writer.writeAtomically(
            data,
            to: paths.profilesFile,
            backup: paths.profilesBackupFile,
            directory: paths.storeDirectory,
            preserveExistingPrimaryAsBackup: migratedOriginal != nil,
            readCap: ProfileStoreLimits.maximumProfilesFileBytes,
            verify: { written in
                guard case .success(let decoded) = ProfilesCodec.decodeStrict(written), decoded == catalog,
                      try damaged == nil || readProfilesFile() == damaged
                else {
                    throw ProfileStoreError.writeVerificationFailed
                }
                if checksNewerProfiles { try requireSameNewerProfiles() }
            }
        )
        migratedOriginal = nil
    }

    /// `damaged` as in ``writeProfiles(_:over:)``.
    private func writeManifest(_ manifest: CleanupManifest, over damaged: POSIXFile.ReadOutcome? = nil) throws {
        let data = try CleanupManifestCodec.encode(manifest)
        try writer.writeAtomically(
            data,
            to: paths.manifestFile,
            backup: paths.manifestBackupFile,
            directory: paths.storeDirectory,
            preserveExistingPrimaryAsBackup: false,
            readCap: ProfileStoreLimits.maximumManifestFileBytes,
            verify: { written in
                guard let decoded = try? CleanupManifestCodec.decode(written), decoded == manifest,
                      try damaged == nil || readManifestFile() == damaged
                else {
                    throw ProfileStoreError.writeVerificationFailed
                }
            }
        )
    }

    // MARK: Helpers

    /// Refuses every later operation as not loaded, for good, also the next step
    /// of one that is suspended. Nothing is written once this has returned, so
    /// the folder can then be removed.
    public func endUse() { closed = true }

    func requireLoaded() throws {
        guard loaded, !closed else { throw ProfileStoreError.notLoaded }
    }

    /// For the preferences, which can be used without the profiles.
    func requireOpen() throws {
        guard !closed else { throw ProfileStoreError.notLoaded }
    }

    func requireReady() throws {
        guard recovery == nil else { throw ProfileStoreError.recoveryRequired }
    }

    /// Before a change of the profile file. Another copy may remove keys only
    /// while this one has no lock, so profiles read without it, or before it was
    /// lost, are written only if the file still holds exactly them.
    func requireWritable() throws {
        guard let presence, !isReadUnderLock || presence.isLost else { return }
        guard !presence.isLost else { throw ProfileStoreError.profilesFileChanged }
        guard presence.announceForChange() else { throw ProfileStoreError.ioFailure(code: EWOULDBLOCK) }
        let isFirst = try catalog == ProfileCatalog() && readProfilesFile() == .missing
        guard isFirst || isProfilesFileCurrent() else { throw ProfileStoreError.profilesFileChanged }
        isReadUnderLock = true
    }

    func requireManifestReady() throws {
        guard !manifestCorrupt else { throw ProfileStoreError.manifestRecoveryRequired }
        try resolveManifestWrite()
    }

    /// Whether the backup exists, decodes and can be written, so
    /// `backupAvailable` reflects a restore that will actually succeed (not a
    /// present-but-corrupt or pre-migration backup that would throw).
    private func backupIsRestorable() -> Bool {
        (try? restorableBackup()) != nil
    }

    /// Writes a file with the same fail-closed 0600 discipline as store
    /// artifacts: a fresh temp file in the target's directory, then atomic rename.
    private func writeSecureFile(_ data: Data, to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        let temp = directory.appendingPathComponent(".tmp.\(UUID().uuidString)")
        try POSIXFile.writeNewFile(data, to: temp)
        do {
            try POSIXFile.rename(from: temp, to: url)
        } catch {
            POSIXFile.remove(temp)
            throw error
        }
    }

    private func makeReport(
        _ reason: RecoveryReport.Reason,
        byteCount: Int,
        hash: String?,
        version: Int?
    ) -> RecoveryReport {
        RecoveryReport(
            reason: reason,
            backupAvailable: backupIsRestorable(),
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

    func timestamp() -> String {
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
