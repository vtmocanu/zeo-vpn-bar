import Darwin
import Foundation
import VPNCore

/// Limits of imported client identities.
public enum ClientIdentityContract {
    /// The largest PKCS#12 file accepted, on import and at connect.
    public static let maximumFileBytes = 30_720
    /// The longest certificate passphrase accepted (the `engine.start` limit).
    public static let maximumPassphraseBytes = 1_024
    /// The most text that a file's certificates and key may make.
    static let maximumUnpackedBytes = 32 * 1_024
}

/// Validates PKCS#12 files. Production uses ``ClientIdentityCheckLauncher``;
/// tests inject a double, for example to count validation calls.
protocol ClientIdentityValidating: Sendable {
    /// Returns what the certificate shows about itself, or nil when that
    /// cannot be read. Missing details are never an error.
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails?
    /// The file's certificates and its private key as PEM text. Only the
    /// separate process does this, because the key passes through memory that
    /// cannot be wiped; every other validator refuses.
    func unpack(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> SecretBytes
}

extension ClientIdentityValidating {
    func unpack(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> SecretBytes {
        throw ClientIdentityError.checkDidNotFinish
    }
}

struct SystemClientIdentityValidator: ClientIdentityValidating {
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        try PKCS12Validation.validate(contents, passphrase: passphrase)
    }
}

/// The client identity store: app-owned copies of imported PKCS#12 files in
/// the owner-only `identities/` directory, one 0600 file per identity named
/// by its ``ClientIdentityID``. The copy stays encrypted; its passphrase is
/// held elsewhere (Keychain) and only passes through here, borrowed, during
/// import. Nothing here stores a secret.
extension ProfileStore {
    /// Imports the PKCS#12 file at `source` as a new identity and returns its
    /// ID with the certificate's display details.
    ///
    /// The source is read with ``ClientIdentityFileReader``'s rules, validated with
    /// `passphrase`, and written to a new file created `O_EXCL`, set to 0600
    /// with `fchmod`, and fsynced with its directory. No decrypted material is
    /// written. The identity counts as referenced for the unreferenced-identity
    /// sweep until a profile referencing it is saved or it is removed.
    ///
    /// Validation runs off the actor, so other store calls are served while
    /// it runs. Cancelling ends it and nothing is written. The store's state is checked again before the copy is
    /// written.
    ///
    /// The details are stored with the copy, before it is flushed. Failing to
    /// read or store them does not fail the import.
    public func importClientIdentity(
        from source: URL,
        passphrase: borrowing SecretBytes
    ) async throws -> ImportedClientIdentity {
        try requireLoaded()
        try requireReady()
        guard passphrase.count <= ClientIdentityContract.maximumPassphraseBytes else {
            throw ClientIdentityError.passphraseTooLong
        }
        let contents = try ClientIdentityFileReader.read(at: source)
        let details = try await Self.validate(contents, passphrase: passphrase, with: identityValidator)
        try Task.checkCancellation()
        try requireLoaded()
        try requireReady()

        let identity = ClientIdentityID()
        let target = paths.identityFile(identity)
        try POSIXFile.ensureDirectory(paths.storeDirectory)
        try POSIXFile.ensureDirectory(paths.identitiesDirectory)
        try POSIXFile.fsyncDirectory(paths.storeDirectory)
        var stored = false
        try contents.withUnsafeBytes { bytes in
            try POSIXFile.writeNewFile(bytes: bytes, to: target) { file in
                if let details { stored = detailsStorage.write(details, file) }
            }
        }
        do {
            try POSIXFile.fsyncDirectory(paths.identitiesDirectory)
        } catch {
            POSIXFile.remove(target)
            throw error
        }
        unsavedImports.insert(identity)
        guard let details else { return ImportedClientIdentity(id: identity, details: .unreadable) }
        return ImportedClientIdentity(id: identity, details: stored ? .saved(details) : .notSaved(details))
    }

    /// Opens a PKCS#12 file that an OpenVPN file names, and returns its
    /// certificates and its key as PEM text for the import. Nothing is stored.
    /// The file is read by the same rules as for an identity.
    @concurrent
    public nonisolated func unpackClientIdentity(
        from source: URL, passphrase: borrowing SecretBytes
    ) async throws -> SecretBytes {
        guard passphrase.count <= ClientIdentityContract.maximumPassphraseBytes else {
            throw ClientIdentityError.passphraseTooLong
        }
        let contents = try ClientIdentityFileReader.read(at: source)
        var text: SecretBytes?
        try await withTaskExecutorPreference(OwnThread.shared) {
            text = try await Self.unpackHere(contents, passphrase: passphrase, with: identityValidator)
        }
        guard let text = text.take() else { throw ClientIdentityError.checkDidNotFinish }
        return text
    }

    /// The stored details of every certificate a profile references. One
    /// without readable details is left out. Refused while the profiles need recovery.
    public func clientIdentityDetails() throws -> [ClientIdentityID: ClientIdentityDetails] {
        try requireLoaded()
        try requireReady()
        var found: [ClientIdentityID: ClientIdentityDetails] = [:]
        for identity in catalog.profiles.compactMap(\.clientIdentityID) {
            guard let file = try? ClientIdentityFileReader.open(
                inDirectory: paths.identitiesDirectory, name: identity.rawValue
            ) else { continue }
            defer { close(file) }
            found[identity] = ClientIdentityDetailsStorage.read(file)
        }
        return found
    }

    /// Reads the details of an identity imported without them and stores them
    /// with its copy, whose bytes do not change.
    ///
    /// One descriptor is held from the read, through validation, to the write,
    /// so the details go to the file that was validated. Before the write the
    /// store must still be ready and the name must still lead to that file;
    /// a removal or replacement by this store in between is refused with
    /// `fileNotFound`. Bytes that another program changes in place are not
    /// noticed. There is no suspension between that check and the write.
    public func readDetails(
        of identity: ClientIdentityID,
        passphrase: borrowing SecretBytes
    ) async throws -> ClientIdentityDetailsResult {
        try requireLoaded()
        try requireReady()
        guard passphrase.count <= ClientIdentityContract.maximumPassphraseBytes else {
            throw ClientIdentityError.passphraseTooLong
        }
        let directory = paths.identitiesDirectory
        let file = try ClientIdentityFileReader.open(inDirectory: directory, name: identity.rawValue)
        defer { close(file) }
        let contents = try ClientIdentityFileReader.read(file)
        let details = try await Self.validate(contents, passphrase: passphrase, with: identityValidator)

        try Task.checkCancellation()
        try requireLoaded()
        try requireReady()
        guard try ClientIdentityFileReader.isCurrent(file, inDirectory: directory, name: identity.rawValue) else {
            throw ClientIdentityError.fileNotFound
        }
        guard let details else { return .unreadable }
        guard detailsStorage.write(details, file) else { return .notSaved(details) }
        // After a failed flush the details may still be visible, and a reload
        // would show them. Reading them back settles that; it does not prove
        // that they are durable.
        guard detailsStorage.flush(file) || ClientIdentityDetailsStorage.read(file) == details else {
            return .notSaved(details)
        }
        return .saved(details)
    }

    /// Runs validation on a thread of its own, neither on the actor nor on a
    /// thread that other tasks need.
    @concurrent
    private static func validate(
        _ contents: borrowing SecretBytes,
        passphrase: borrowing SecretBytes,
        with validator: any ClientIdentityValidating
    ) async throws -> ClientIdentityDetails? {
        try await withTaskExecutorPreference(OwnThread.shared) {
            try await validateHere(contents, passphrase: passphrase, with: validator)
        }
    }

    /// The two calls that wait. `@concurrent` makes each start on the thread
    /// that its caller prefers.
    @concurrent
    private static func validateHere(
        _ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes, with validator: any ClientIdentityValidating
    ) async throws -> ClientIdentityDetails? {
        try validator.validate(contents, passphrase: passphrase)
    }

    @concurrent
    private static func unpackHere(
        _ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes, with validator: any ClientIdentityValidating
    ) async throws -> SecretBytes {
        try validator.unpack(contents, passphrase: passphrase)
    }

    /// Reads an imported identity for a connection attempt, with the same
    /// rules as import: no symbolic link at the file or at `identities/`, a
    /// regular file, at most ``ClientIdentityContract/maximumFileBytes`` bytes
    /// counted as read.
    public func readClientIdentity(_ identity: ClientIdentityID) throws -> SecretBytes {
        try requireLoaded()
        return try ClientIdentityFileReader.read(inDirectory: paths.identitiesDirectory, name: identity.rawValue)
    }

    /// Whether `passphrase` certainly does not open `contents`, asked before a
    /// sign-in. False when it opens them, and also when the check ends in any
    /// other way: then the sign-in decides, as without this check. Cancelling
    /// ends the check.
    @concurrent
    public nonisolated func isWrongPassphrase(
        _ passphrase: borrowing SecretBytes, for contents: borrowing SecretBytes
    ) async -> Bool {
        do {
            _ = try await Self.validate(contents, passphrase: passphrase, with: identityValidator)
            return false
        } catch {
            return error as? ClientIdentityError == .wrongPassphrase
        }
    }

    /// Removes an imported identity's file: the `removeClientIdentity`
    /// cleanup step, and discarding an import that will not be saved.
    ///
    /// Refused with `identityInUse` while a profile that is not pending
    /// deletion references it, or one of a newer version may. The file is unlinked relative to `identities/`
    /// opened without following a symbolic link. A file or directory already
    /// gone counts as removed.
    public func removeClientIdentity(_ identity: ClientIdentityID) throws {
        try requireLoaded()
        try requireReady()
        try syncProfiles()
        // A deleted profile no longer holds its copy, once that is durable.
        // Records that need recovery name no deleted profile.
        if manifestState == .ready { try syncCleanupRecords() }
        guard catalog.holders(of: identity).allSatisfy(manifest.isTombstoned) else {
            throw ClientIdentityError.identityInUse
        }
        // One that is only in the file may use it, too.
        try requireSameNewerProfiles()
        let directory: Int32
        do {
            directory = try ClientIdentityFileReader.openDirectory(
                paths.identitiesDirectory,
                missing: DirectoryMissing()
            ) { ProfileStoreError.ioFailure(code: $0) }
        } catch is DirectoryMissing {
            unsavedImports.remove(identity)
            return
        }
        defer { close(directory) }
        if unlinkat(directory, identity.rawValue, 0) == 0 {
            guard fsync(directory) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        } else if errno != ENOENT {
            throw ProfileStoreError.ioFailure(code: errno)
        }
        unsavedImports.remove(identity)
    }

    /// Removes every identity file no profile references and returns the IDs
    /// removed, in directory order.
    ///
    /// Removes nothing while the catalog has a profile of a newer version: which
    /// files that one uses is not known here. The same when the profile file is
    /// missing, because it may come back, and when it no longer holds this
    /// catalog, because another copy of the app wrote it.
    ///
    /// Runs only with a loaded, ready catalog and a readable manifest: in
    /// recovery the catalog is empty, so every file would look unreferenced.
    /// Identities imported in this session and not yet saved are kept. Only
    /// regular files whose name is a canonical identity ID are removed, as
    /// seen by `lstat`; anything else in the directory is left alone and
    /// nothing is recursed into. A missing directory means nothing to remove,
    /// and a file already gone counts as removed.
    @discardableResult
    public func removeUnreferencedClientIdentities() throws -> [ClientIdentityID] {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try syncProfiles()
        guard catalog.newer.isEmpty, isProfilesFileCurrent() else { return [] }

        let fd = paths.identitiesDirectory.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else {
                errno = EINVAL
                return -1
            }
            return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        }
        if fd < 0 {
            let code = errno
            if code == ENOENT { return [] }
            throw ProfileStoreError.ioFailure(code: code)
        }
        guard let directory = fdopendir(fd) else {
            let code = errno
            close(fd)
            throw ProfileStoreError.ioFailure(code: code)
        }
        defer { closedir(directory) }

        var candidates: [ClientIdentityID] = []
        while true {
            errno = 0
            guard let entry = readdir(directory) else {
                if errno != 0 { throw ProfileStoreError.ioFailure(code: errno) }
                break
            }
            let name = withUnsafeBytes(of: entry.pointee.d_name) { raw in
                String(decoding: raw.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
            }
            if let identity = ClientIdentityID(rawValue: name) {
                candidates.append(identity)
            }
        }

        let referenced = Set(catalog.profiles.compactMap(\.clientIdentityID)).union(unsavedImports)
        var removed: [ClientIdentityID] = []
        for identity in candidates where !referenced.contains(identity) {
            var status = stat()
            if fstatat(fd, identity.rawValue, &status, AT_SYMLINK_NOFOLLOW) != 0 {
                let code = errno
                if code == ENOENT { continue }
                throw ProfileStoreError.ioFailure(code: code)
            }
            guard (status.st_mode & S_IFMT) == S_IFREG else { continue }
            if unlinkat(fd, identity.rawValue, 0) != 0 {
                let code = errno
                if code == ENOENT { continue }
                throw ProfileStoreError.ioFailure(code: code)
            }
            removed.append(identity)
        }
        if !removed.isEmpty, fsync(fd) != 0 {
            throw ProfileStoreError.ioFailure(code: errno)
        }
        return removed
    }
}

private struct DirectoryMissing: Error {}
