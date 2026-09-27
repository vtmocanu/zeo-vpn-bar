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
/// temporary name and renamed. The source is opened with `O_NOFOLLOW` and
/// `O_NONBLOCK`, must be a regular file, and at most 64 MiB is copied,
/// counted on bytes read.
final class RunnerStager: RunnerStaging, @unchecked Sendable {
    static let maximumBytes = 64 * 1_024 * 1_024
    static let directoryMode: mode_t = 0o755
    static let fileMode: mode_t = 0o555
    static let productionDirectory = "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper-runner"

    private let lock = NSLock()
    private let source: String
    private let directory: String
    private let owner: uid_t
    private let group: gid_t
    private let anchor: String
    private let verifier: @Sendable () throws -> RunnerVerifier
    private var staged = false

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

    var stagedRunnerLocation: String { directory + "/" + EngineRunnerProtocolContract.executableName }

    func stagedRunnerPath() throws -> String {
        try lock.withLock {
            if !staged {
                try stage()
                staged = true
            }
        }
        return stagedRunnerLocation
    }

    func verifyStagedRunner(at path: String) throws {
        do {
            try checkComponents(of: path, leafIsFile: true)
            try verifier().verifyStagedExecutable(at: URL(fileURLWithPath: path))
        } catch {
            // Stage afresh before the next launch.
            lock.withLock { staged = false }
            throw error
        }
    }

    // MARK: Staging

    private func stage() throws {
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

        let name = EngineRunnerProtocolContract.executableName
        let temporary = name + ".staging"
        _ = unlinkat(directoryDescriptor, temporary, 0)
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
        guard renameat(directoryDescriptor, temporary, directoryDescriptor, name) == 0 else {
            let code = errno
            _ = unlinkat(directoryDescriptor, temporary, 0)
            throw RunnerStagingError.writeFailed(errno: code)
        }
        try checkComponents(of: stagedRunnerLocation, leafIsFile: true)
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
