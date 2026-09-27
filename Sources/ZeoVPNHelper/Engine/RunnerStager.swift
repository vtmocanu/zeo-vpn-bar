import Darwin
import EngineRunnerProtocol
import Foundation
import RunnerTrust

/// Why staging refused the runner.
enum RunnerStagingError: Error, Equatable {
    case sourceUnavailable
    case sourceNotRegularFile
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
/// other-writable, the leaf is exactly 0755, and the copy is exactly 0555,
/// owned by the expected owner and group, written with `O_EXCL` under a
/// temporary name and renamed with `RENAME_EXCL`, which fails rather than
/// replace an existing name. The source is opened with `O_NOFOLLOW` and
/// `O_NONBLOCK`, must be a regular file, and at most 64 MiB is copied,
/// counted on bytes read.
///
/// Each staging writes a new generation: the executable name, a dot and 16
/// random hex digits. A name is handed out only while it is the current
/// generation, and its file stays until every holder has released it. A
/// refused verification retires the generation it verified, and only that
/// one.
final class RunnerStager: RunnerStaging, @unchecked Sendable {
    static let maximumBytes = 64 * 1_024 * 1_024
    static let directoryMode: mode_t = 0o755
    static let fileMode: mode_t = 0o555
    static let productionDirectory = "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper-runner"
    static let generationSuffixLength = 16
    static let temporarySuffix = ".staging"

    private let lock = NSLock()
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

    /// `verifier` is resolved on every verification, so an identity
    /// installed after startup is used. The component walk starts at
    /// `anchor`, which is "/" in production; a test run as the desktop user
    /// anchors it at its own sandbox, since its temporary directory's
    /// ancestors are not searchable by others.
    init(
        source: String,
        directory: String,
        owner: uid_t,
        group: gid_t,
        anchor: String = "/",
        verifier: @escaping @Sendable () throws -> RunnerVerifier = { try RunnerVerifier.installed() }
    ) {
        self.source = source
        self.directory = directory
        self.owner = owner
        self.group = group
        self.anchor = anchor
        self.verifier = verifier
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
        do {
            try checkComponents(of: path, leafIsFile: true)
            try verifier().verifyStagedExecutable(at: URL(fileURLWithPath: path))
        } catch {
            // The next hand-out stages a new generation. A generation staged
            // after this one is not touched.
            lock.withLock {
                if let name = generationName(of: path), current == name { current = nil }
            }
            throw error
        }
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
            if current != name { removeEntry(name) }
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
                if current == name { current = nil }
            }
        }
    }

    // MARK: Names

    /// The generation name `path` refers to: exactly the staging directory,
    /// a slash and a generation name. Nil for anything else.
    private func generationName(of path: String) -> String? {
        let prefix = directory + "/"
        guard path.hasPrefix(prefix) else { return nil }
        let name = String(path.dropFirst(prefix.count))
        return Self.isGenerationName(name) ? name : nil
    }

    static func isGenerationName(_ name: String) -> Bool {
        let stem = EngineRunnerProtocolContract.executableName + "."
        guard name.hasPrefix(stem) else { return false }
        let suffix = name.utf8.dropFirst(stem.utf8.count)
        return suffix.count == generationSuffixLength
            && suffix.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// A generation, its temporary file, or the single fixed name an
    /// earlier build staged.
    private func isRemovable(_ name: String) -> Bool {
        if name == EngineRunnerProtocolContract.executableName || Self.isGenerationName(name) { return true }
        guard name.hasSuffix(Self.temporarySuffix) else { return false }
        return Self.isGenerationName(String(name.dropLast(Self.temporarySuffix.count)))
    }

    private static func randomGenerationName() -> String {
        var bytes = [UInt8](repeating: 0, count: generationSuffixLength / 2)
        arc4random_buf(&bytes, bytes.count)
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return EngineRunnerProtocolContract.executableName + "." + hex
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

        try prepareDirectory()
        try checkComponents(of: directory, leafIsFile: false)
        let directoryDescriptor = Darwin.open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard directoryDescriptor >= 0 else { throw RunnerStagingError.unsafeDirectory }
        defer { Darwin.close(directoryDescriptor) }

        let name = Self.randomGenerationName()
        let temporary = name + Self.temporarySuffix
        let output = openat(directoryDescriptor, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, Self.fileMode)
        guard output >= 0 else { throw RunnerStagingError.writeFailed(errno: errno) }
        do {
            try copy(from: input, to: output)
            guard fchown(output, owner, group) == 0, fchmod(output, Self.fileMode) == 0 else {
                throw RunnerStagingError.writeFailed(errno: errno)
            }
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
            try checkComponents(of: directory + "/" + name, leafIsFile: true)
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
    /// staged file (a regular file, mode exactly 0555, the expected owner
    /// and group).
    func checkComponents(of path: String, leafIsFile: Bool) throws {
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
                guard type == S_IFREG, mode == Self.fileMode, info.st_uid == owner, info.st_gid == group else {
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
                guard mode == Self.directoryMode, info.st_uid == owner else { throw RunnerStagingError.unsafeDirectory }
            }
        }
    }
}
