import Darwin
import Foundation
import VPNCore

/// Limits of imported client identities.
public enum ClientIdentityContract {
    /// The largest PKCS#12 file accepted, on import and at connect.
    public static let maximumFileBytes = 30_720
    /// The longest certificate passphrase accepted (the `engine.start` limit).
    public static let maximumPassphraseBytes = 1_024
}

/// Whether PKCS#12 validation is available, and the validation itself.
/// Production uses ``SystemClientIdentityValidator``; tests inject a double to
/// reach the refusal taken on macOS 14 and to count validation calls.
protocol ClientIdentityValidating: Sendable {
    var isAvailable: Bool { get }
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws
}

struct SystemClientIdentityValidator: ClientIdentityValidating {
    var isAvailable: Bool { PKCS12Validation.isAvailable }

    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws {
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
    /// ID.
    ///
    /// Refused on macOS 14 before the source is opened. The source is read
    /// with ``ClientIdentityFileReader``'s rules, validated with
    /// `passphrase`, and written to a new file created `O_EXCL`, set to 0600
    /// with `fchmod`, and fsynced with its directory. No decrypted material is
    /// written. The identity counts as referenced for the unreferenced-identity
    /// sweep until a profile referencing it is saved or it is removed.
    ///
    /// Validation runs off the actor, so other store calls are served while
    /// it runs; the store's state is checked again before the copy is
    /// written.
    public func importClientIdentity(
        from source: URL,
        passphrase: borrowing SecretBytes
    ) async throws -> ClientIdentityID {
        try requireLoaded()
        try requireReady()
        guard identityValidator.isAvailable else { throw ClientIdentityError.importRequiresMacOS15 }
        guard passphrase.count <= ClientIdentityContract.maximumPassphraseBytes else {
            throw ClientIdentityError.passphraseTooLong
        }
        let contents = try ClientIdentityFileReader.read(at: source)
        try await Self.validate(contents, passphrase: passphrase, with: identityValidator)
        try requireLoaded()
        try requireReady()

        let identity = ClientIdentityID()
        let target = paths.identityFile(identity)
        try POSIXFile.ensureDirectory(paths.storeDirectory)
        try POSIXFile.ensureDirectory(paths.identitiesDirectory)
        try POSIXFile.fsyncDirectory(paths.storeDirectory)
        try contents.withUnsafeBytes { bytes in
            try POSIXFile.writeNewFile(bytes: bytes, to: target)
        }
        do {
            try POSIXFile.fsyncDirectory(paths.identitiesDirectory)
        } catch {
            POSIXFile.remove(target)
            throw error
        }
        unsavedImports.insert(identity)
        return identity
    }

    /// Runs validation on the generic executor rather than the actor.
    @concurrent
    private static func validate(
        _ contents: borrowing SecretBytes,
        passphrase: borrowing SecretBytes,
        with validator: any ClientIdentityValidating
    ) async throws {
        try validator.validate(contents, passphrase: passphrase)
    }

    /// Reads an imported identity for a connection attempt, with the same
    /// rules as import: no symbolic link at the file or at `identities/`, a
    /// regular file, at most ``ClientIdentityContract/maximumFileBytes`` bytes
    /// counted as read.
    public func readClientIdentity(_ identity: ClientIdentityID) throws -> SecretBytes {
        try requireLoaded()
        return try ClientIdentityFileReader.read(inDirectory: paths.identitiesDirectory, name: identity.rawValue)
    }

    /// Removes an imported identity's file: the `removeClientIdentity`
    /// cleanup step, and discarding an import that will not be saved.
    ///
    /// Refused with `identityInUse` while a profile that is not pending
    /// deletion references it. The file is unlinked relative to `identities/`
    /// opened without following a symbolic link. A file or directory already
    /// gone counts as removed.
    public func removeClientIdentity(_ identity: ClientIdentityID) throws {
        try requireLoaded()
        try requireReady()
        if let holder = catalog.profile(referencing: identity), !manifest.isTombstoned(holder.id) {
            throw ClientIdentityError.identityInUse
        }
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
