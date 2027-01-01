import Darwin
import Foundation
import RunnerTrust

/// Why staging refused the runner.
enum RunnerStagingError: Error, Equatable {
    case sourceUnavailable
    case sourceNotRegularFile
    /// The source has another hard link: it may be a file from elsewhere.
    case sourceHasOtherLinks
    case sourceTooLarge
    case unsafeDirectory
    case writeFailed(errno: Int32)
    case stagedFileUnsafe
}

/// Copies the runner out of the app bundle into a helper-owned directory the
/// dropped engine UID can traverse, and verifies the copy.
///
/// The staging directory is not inside the helper's private store root,
/// which stays 0700: loading a program needs search permission on every
/// path component for the already-dropped UID. Every component must be a
/// real directory owned by the expected owner and not group- or
/// other-writable, and the leaf is exactly 0755. No access control list may
/// widen that: the staging directory and the copy have none, and no
/// ancestor has one that allows a change. The copy is owned by the expected
/// owner and group, written with `O_EXCL` under a temporary name and
/// renamed with `RENAME_EXCL`, which fails rather than replace an existing
/// name. The source is opened with `O_NOFOLLOW` and `O_NONBLOCK`, must be a
/// regular file with a single link, and at most 64 MiB is copied, counted
/// on bytes read.
///
/// The copy is 0400 from its creation, so only its owner can read bytes
/// nobody has checked. A passed verification makes it 0555, through a
/// descriptor bound to the file that was verified. That step is taken once
/// and never undone, so a later refusal takes nothing from a holder.
///
/// One stager serves one kind of runner, in a directory of its own.
///
/// Each staging writes a new generation: the executable name, a dot and 16
/// random hex digits. A name is handed out only while it is the current
/// generation, and its file stays until every holder has released it. A
/// refused verification retires the generation it verified, and only that
/// one.
final class RunnerStager: RunnerStaging, @unchecked Sendable {
    static let maximumBytes = 64 * 1_024 * 1_024
    static let directoryMode: mode_t = 0o755
    static let unverifiedMode: mode_t = 0o400
    static let fileMode: mode_t = 0o555
    static func productionDirectory(for kind: RunnerKind) -> String {
        let name = switch kind {
        case .openConnect: "helper-runner"
        case .openVPN: "helper-openvpn-runner"
        }
        return "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar." + name
    }

    static let generationSuffixLength = 16
    static let temporarySuffix = ".staging"

    private let lock = NSLock()
    private let kind: RunnerKind
    private let source: String
    private let directory: String
    private let owner: uid_t
    private let group: gid_t
    private let anchor: String
    private let verifier: @Sendable () throws -> RunnerVerifier
    /// The generation handed out next, by name.
    private var current: String?
    /// Holders per handed-out generation, by name.
    private var holders: [String: Int] = [:]
    /// Generations with a refused verification. One that was not opened up
    /// before the refusal never is.
    private var refused: Set<String> = []
    /// The generations this stager made 0555 after a passed verification,
    /// each with the file as it was right after that.
    private var opened: [String: StagedFile] = [:]

    /// `verifier` is resolved on every verification, so an identity
    /// installed after startup is used. The component walk starts at
    /// `anchor`, which is "/" in production; a test run as the desktop user
    /// anchors it at its own sandbox, since its temporary directory's
    /// ancestors are not searchable by others.
    init(
        kind: RunnerKind = .openConnect,
        source: String,
        directory: String,
        owner: uid_t,
        group: gid_t,
        anchor: String = "/",
        verifier: (@Sendable () throws -> RunnerVerifier)? = nil
    ) {
        self.kind = kind
        self.source = source
        self.directory = directory
        self.owner = owner
        self.group = group
        self.anchor = anchor
        self.verifier = verifier ?? { try RunnerVerifier.installed(kind) }
    }

    func stagedRunnerPath() throws -> String {
        try lock.withLock {
            let name: String
            if let current {
                name = current
            } else {
                name = try stage()
                current = name
            }
            holders[name, default: 0] += 1
            return directory + "/" + name
        }
    }

    func verifyStagedRunner(at path: String) throws {
        guard let name = generationName(of: path) else { throw RunnerStagingError.stagedFileUnsafe }
        do {
            try checkComponents(of: path, leafIsFile: true, fileModes: [Self.unverifiedMode, Self.fileMode])
            let descriptor = Darwin.open(path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
            guard descriptor >= 0 else { throw RunnerStagingError.stagedFileUnsafe }
            defer { Darwin.close(descriptor) }
            let before = try StagedFile(descriptor: descriptor)
            guard try StagedFile(path: path) == before else { throw RunnerStagingError.stagedFileUnsafe }
            try verifier().verifyStagedExecutable(at: URL(fileURLWithPath: path))
            try lock.withLock { try openUp(name, at: path, descriptor: descriptor, verified: before) }
        } catch {
            // The next hand-out stages a new generation. A generation staged
            // after this one is not touched.
            lock.withLock {
                refused.insert(name)
                if current == name { current = nil }
            }
            throw error
        }
    }

    /// Makes the verified file 0555, or accepts that another holder already
    /// did. Called with the lock held.
    private func openUp(_ name: String, at path: String, descriptor: Int32, verified: StagedFile) throws {
        let now = try StagedFile(descriptor: descriptor)
        guard try StagedFile(path: path) == now else { throw RunnerStagingError.stagedFileUnsafe }
        if let published = opened[name] {
            // Exactly the file this stager opened up, now and when this
            // verification began. If it began before that step, the mode and
            // the change time differ by the step itself.
            guard now == published,
                  verified == published || (verified.mode == Self.unverifiedMode && verified.hasSameContents(as: published))
            else {
                throw RunnerStagingError.stagedFileUnsafe
            }
        } else {
            // Nothing at all may have changed since before the verification.
            guard now == verified, now.mode == Self.unverifiedMode, !refused.contains(name) else {
                throw RunnerStagingError.stagedFileUnsafe
            }
            guard fchmod(descriptor, Self.fileMode) == 0 else { throw RunnerStagingError.writeFailed(errno: errno) }
            let published = try StagedFile(descriptor: descriptor)
            guard published.mode == Self.fileMode, published.hasSameContents(as: verified) else {
                throw RunnerStagingError.stagedFileUnsafe
            }
            opened[name] = published
        }
        try checkComponents(of: path, leafIsFile: true)
    }

    func releaseStagedRunner(at path: String) {
        guard let name = generationName(of: path) else { return }
        lock.withLock {
            guard let count = holders[name] else { return }
            if count > 1 {
                holders[name] = count - 1
                return
            }
            holders[name] = nil
            guard current != name else { return }
            removeEntry(name)
            forget(name)
        }
    }

    func isStagedRunnerPath(_ path: String) -> Bool {
        generationName(of: path) != nil
    }

    func removeUnreferencedGenerations() {
        lock.withLock {
            guard let stream = opendir(directory) else { return }
            defer { closedir(stream) }
            var names: [String] = []
            while let entry = readdir(stream) {
                let name = withUnsafeBytes(of: entry.pointee.d_name) { raw in
                    String(decoding: raw.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
                }
                names.append(name)
            }
            for name in names where holders[name] == nil && isRemovable(name) {
                removeEntry(name)
                forget(name)
                if current == name { current = nil }
            }
        }
    }

    /// Drops what was recorded about a removed generation. Called with the
    /// lock held.
    private func forget(_ name: String) {
        refused.remove(name)
        opened[name] = nil
    }

    // MARK: Names

    /// The generation name `path` refers to: exactly the staging directory,
    /// a slash and a generation name. Nil for anything else.
    private func generationName(of path: String) -> String? {
        let prefix = directory + "/"
        guard path.hasPrefix(prefix) else { return nil }
        let name = String(path.dropFirst(prefix.count))
        return Self.isGenerationName(name, of: kind) ? name : nil
    }

    static func isGenerationName(_ name: String, of kind: RunnerKind = .openConnect) -> Bool {
        let stem = kind.identifier + "."
        guard name.hasPrefix(stem) else { return false }
        let suffix = name.utf8.dropFirst(stem.utf8.count)
        return suffix.count == generationSuffixLength
            && suffix.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// A generation, its temporary file, or the single fixed name an
    /// earlier build staged.
    private func isRemovable(_ name: String) -> Bool {
        if name == kind.identifier || Self.isGenerationName(name, of: kind) { return true }
        guard name.hasSuffix(Self.temporarySuffix) else { return false }
        return Self.isGenerationName(String(name.dropLast(Self.temporarySuffix.count)), of: kind)
    }

    private func randomGenerationName() -> String {
        var bytes = [UInt8](repeating: 0, count: Self.generationSuffixLength / 2)
        arc4random_buf(&bytes, bytes.count)
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return kind.identifier + "." + hex
    }

    /// Unlinks a regular file in the staging directory by name, without
    /// following a link. Called with the lock held.
    private func removeEntry(_ name: String) {
        let descriptor = Darwin.open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard descriptor >= 0 else { return }
        defer { Darwin.close(descriptor) }
        var info = stat()
        guard fstatat(descriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0, info.st_mode & S_IFMT == S_IFREG else { return }
        _ = unlinkat(descriptor, name, 0)
    }

    // MARK: Staging

    /// Writes a new generation and returns its name. Called with the lock
    /// held.
    private func stage() throws -> String {
        let input = Darwin.open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard input >= 0 else { throw RunnerStagingError.sourceUnavailable }
        defer { Darwin.close(input) }
        var info = stat()
        guard fstat(input, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
            throw RunnerStagingError.sourceNotRegularFile
        }
        guard info.st_nlink == 1 else { throw RunnerStagingError.sourceHasOtherLinks }

        try prepareDirectory()
        try checkComponents(of: directory, leafIsFile: false)
        let directoryDescriptor = Darwin.open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard directoryDescriptor >= 0 else { throw RunnerStagingError.unsafeDirectory }
        defer { Darwin.close(directoryDescriptor) }

        let name = randomGenerationName()
        let temporary = name + Self.temporarySuffix
        let output = openat(directoryDescriptor, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, Self.unverifiedMode)
        guard output >= 0 else { throw RunnerStagingError.writeFailed(errno: errno) }
        do {
            // Owner, mode and no access control list, before the first byte.
            guard fchown(output, owner, group) == 0, fchmod(output, Self.unverifiedMode) == 0 else {
                throw RunnerStagingError.writeFailed(errno: errno)
            }
            guard AccessControlList.isAbsent(on: output) else { throw RunnerStagingError.stagedFileUnsafe }
            try copy(from: input, to: output)
            if fcntl(output, F_FULLFSYNC) != 0, fsync(output) != 0 {
                throw RunnerStagingError.writeFailed(errno: errno)
            }
        } catch {
            Darwin.close(output)
            _ = unlinkat(directoryDescriptor, temporary, 0)
            throw error
        }
        Darwin.close(output)
        guard renameatx_np(directoryDescriptor, temporary, directoryDescriptor, name, UInt32(RENAME_EXCL)) == 0 else {
            let code = errno
            _ = unlinkat(directoryDescriptor, temporary, 0)
            throw RunnerStagingError.writeFailed(errno: code)
        }
        do {
            try checkComponents(of: directory + "/" + name, leafIsFile: true, fileModes: [Self.unverifiedMode])
        } catch {
            _ = unlinkat(directoryDescriptor, name, 0)
            throw error
        }
        return name
    }

    /// Creates the leaf directory when it is missing; its parent must exist.
    private func prepareDirectory() throws {
        var info = stat()
        if lstat(directory, &info) == 0 { return }
        guard errno == ENOENT else { throw RunnerStagingError.unsafeDirectory }
        guard mkdir(directory, Self.directoryMode) == 0 || errno == EEXIST else {
            throw RunnerStagingError.unsafeDirectory
        }
        let descriptor = Darwin.open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard descriptor >= 0 else { throw RunnerStagingError.unsafeDirectory }
        defer { Darwin.close(descriptor) }
        guard fchown(descriptor, owner, group) == 0, fchmod(descriptor, Self.directoryMode) == 0 else {
            throw RunnerStagingError.unsafeDirectory
        }
    }

    /// Copies at most `maximumBytes`, counted on bytes read; one byte more
    /// fails.
    private func copy(from input: Int32, to output: Int32) throws {
        var buffer = [UInt8](repeating: 0, count: 65_536)
        var total = 0
        while true {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(input, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR { continue }
                throw RunnerStagingError.writeFailed(errno: errno)
            }
            if count == 0 { return }
            total += count
            guard total <= Self.maximumBytes else { throw RunnerStagingError.sourceTooLarge }
            var offset = 0
            while offset < count {
                let written = buffer.withUnsafeBytes { Darwin.write(output, $0.baseAddress! + offset, count - offset) }
                if written < 0 {
                    if errno == EINTR { continue }
                    throw RunnerStagingError.writeFailed(errno: errno)
                }
                offset += written
            }
        }
    }

    // MARK: Checks

    /// Walks every component of `path` from the root with `lstat`: each
    /// directory is a real directory owned by root or the expected owner,
    /// not group- or other-writable, and searchable by others. The leaf is
    /// the staging directory (mode exactly 0755, the expected owner) or the
    /// staged file (a regular file, one of `fileModes`, the expected owner
    /// and group). Those two have no access control list; a directory above
    /// them has none that allows a change.
    func checkComponents(of path: String, leafIsFile: Bool, fileModes: Set<mode_t> = [RunnerStager.fileMode]) throws {
        let parts = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard path.hasPrefix("/"), !parts.isEmpty, !parts.contains("."), !parts.contains("..") else {
            throw RunnerStagingError.unsafeDirectory
        }
        var current = ""
        var components = [("/", false)]
        for (index, part) in parts.enumerated() {
            current += "/" + part
            components.append((current, index == parts.count - 1))
        }
        for (component, isLeaf) in components where component == anchor || component.hasPrefix(anchor == "/" ? "/" : anchor + "/") {
            var info = stat()
            guard lstat(component, &info) == 0 else { throw RunnerStagingError.unsafeDirectory }
            let type = info.st_mode & S_IFMT
            let mode = info.st_mode & 0o7777
            if isLeaf && leafIsFile {
                guard type == S_IFREG, fileModes.contains(mode), info.st_uid == owner, info.st_gid == group,
                      AccessControlList.isAbsent(at: component)
                else {
                    throw RunnerStagingError.stagedFileUnsafe
                }
                continue
            }
            guard type == S_IFDIR,
                  info.st_uid == 0 || info.st_uid == owner,
                  mode & 0o022 == 0,
                  mode & 0o001 != 0
            else {
                throw RunnerStagingError.unsafeDirectory
            }
            let isStagingDirectory = leafIsFile ? component == directory : isLeaf
            if isStagingDirectory {
                guard mode == Self.directoryMode, info.st_uid == owner, AccessControlList.isAbsent(at: component) else {
                    throw RunnerStagingError.unsafeDirectory
                }
            } else if AccessControlList.mayAllowChanges(at: component) {
                throw RunnerStagingError.unsafeDirectory
            }
        }
    }
}

/// What identifies a staged file and shows that nobody changed it.
private struct StagedFile: Equatable {
    let device: dev_t
    let inode: ino_t
    let size: off_t
    let modified: [Int]
    let changed: [Int]
    let mode: mode_t

    init(descriptor: Int32) throws {
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { throw RunnerStagingError.stagedFileUnsafe }
        self.init(info)
    }

    init(path: String) throws {
        var info = stat()
        guard lstat(path, &info) == 0 else { throw RunnerStagingError.stagedFileUnsafe }
        self.init(info)
    }

    private init(_ info: stat) {
        device = info.st_dev
        inode = info.st_ino
        size = info.st_size
        modified = [info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec]
        changed = [info.st_ctimespec.tv_sec, info.st_ctimespec.tv_nsec]
        mode = info.st_mode & 0o7777
    }

    /// The same file with the same bytes. Opening it up moves its change
    /// time and mode, so those two may differ.
    func hasSameContents(as other: StagedFile) -> Bool {
        device == other.device && inode == other.inode && size == other.size && modified == other.modified
    }
}

/// Reads macOS extended access control lists, which can allow what the mode
/// bits do not. A list that cannot be read counts as one that allows it.
private enum AccessControlList {
    private static let changes: [acl_perm_t] = [
        ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER,
    ]

    static func isAbsent(on descriptor: Int32) -> Bool {
        errno = 0
        return isEmpty(acl_get_fd_np(descriptor, ACL_TYPE_EXTENDED), code: errno)
    }

    static func isAbsent(at path: String) -> Bool {
        errno = 0
        return isEmpty(acl_get_link_np(path, ACL_TYPE_EXTENDED), code: errno)
    }

    /// Whether an entry allows someone to add, replace or remove something
    /// in the directory, or to change the directory itself.
    static func mayAllowChanges(at path: String) -> Bool {
        errno = 0
        let list = acl_get_link_np(path, ACL_TYPE_EXTENDED)
        let code = errno
        guard let list else { return !meansNoList(code) }
        defer { acl_free(UnsafeMutableRawPointer(list)) }
        guard acl_valid(list) == 0 else { return true }
        // Entries by index. At most `ACL_MAX_ENTRIES` exist, so the index
        // after the last one ends the loop.
        for index in 0...Int32(ACL_MAX_ENTRIES) {
            var entry: acl_entry_t?
            errno = 0
            guard acl_get_entry(list, index, &entry) == 0 else { return errno != EINVAL }
            guard let found = entry else { return true }
            var tag = ACL_UNDEFINED_TAG
            guard acl_get_tag_type(found, &tag) == 0 else { return true }
            guard tag != ACL_EXTENDED_DENY else { continue }
            var permissions: acl_permset_t?
            guard acl_get_permset(found, &permissions) == 0, let permissions else { return true }
            if changes.contains(where: { acl_get_perm_np(permissions, $0) != 0 }) { return true }
        }
        return true
    }

    private static func isEmpty(_ list: acl_t?, code: Int32) -> Bool {
        guard let list else { return meansNoList(code) }
        defer { acl_free(UnsafeMutableRawPointer(list)) }
        // On a valid list, EINVAL means only that there is no such entry.
        guard acl_valid(list) == 0 else { return false }
        var entry: acl_entry_t?
        errno = 0
        return acl_get_entry(list, 0, &entry) != 0 && errno == EINVAL
    }

    /// No list on the file, or a file system without such lists.
    private static func meansNoList(_ code: Int32) -> Bool {
        code == ENOENT || code == ENOTSUP || code == EOPNOTSUPP
    }
}
