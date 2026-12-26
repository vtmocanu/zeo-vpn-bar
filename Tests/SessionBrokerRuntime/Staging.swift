import CryptoKit
import Darwin
import Foundation
import Security
import SessionBrokerCore

/// Where the broker stages and who must own it. Production is root:wheel under
/// the lane's `.m9` directory; tests use a temporary tree owned by the caller.
public struct StagingPolicy: Sendable {
    /// The `.m9` directory. Created 0755 if missing.
    public let parent: String
    /// Each must be a directory owned by `owner`, not group- or other-writable.
    public let ancestors: [String]
    public let owner: uid_t
    public let group: gid_t
    /// Reads the signing identifier of the program at a path, one for each
    /// architecture; nil unless every one has one.
    let signingIdentifiers: @Sendable (String) -> [String]?

    init(parent: String, ancestors: [String], owner: uid_t, group: gid_t, signingIdentifiers: @escaping @Sendable (String) -> [String]?) {
        self.parent = parent
        self.ancestors = ancestors
        self.owner = owner
        self.group = group
        self.signingIdentifiers = signingIdentifiers
    }

    public static let production = StagingPolicy(
        parent: "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9",
        ancestors: ["/", "/Library", "/Library/Application Support"],
        owner: 0,
        group: 0,
        signingIdentifiers: StagedIdentity.read
    )
}

/// The signing identifier each staged program must carry. A running copy whose
/// file is gone is recognized by nothing else (`SystemProcessScanner`), so
/// staging refuses a program signed under any other.
enum StagedIdentity {
    /// The file's name or, as the linker signs a build, `name-<hash>`.
    static func matches(_ identifier: String, name: String) -> Bool {
        identifier == name || identifier.hasPrefix(name + "-")
    }

    /// The identifier of each architecture in a program; nil unless all are signed.
    static func read(_ path: String) -> [String]? {
        guard let architectures = architectures(path) else { return nil }
        var identifiers: [String] = []
        for (type, subtype) in architectures {
            let attributes = [kSecCodeAttributeArchitecture: type, kSecCodeAttributeSubarchitecture: subtype] as CFDictionary
            var code: SecStaticCode?
            var information: CFDictionary?
            guard SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attributes, &code) == errSecSuccess,
                  let code, SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
                  let identifier = (information as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String else { return nil }
            identifiers.append(identifier)
        }
        return identifiers
    }

    /// The CPU type and subtype of each architecture, from the file's header.
    static func architectures(_ path: String) -> [(Int32, Int32)]? {
        guard let file = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? file.close() }
        guard let header = try? file.read(upToCount: 4_096) else { return nil }
        let bytes = [UInt8](header)
        func word(_ offset: Int, littleEndian: Bool) -> Int32? {
            guard offset + 4 <= bytes.count else { return nil }
            let value = bytes[offset..<(offset + 4)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return Int32(bitPattern: littleEndian ? value.byteSwapped : value)
        }
        switch word(0, littleEndian: false).map(UInt32.init(bitPattern:)) {
        case 0xCFFA_EDFE: // One 64-bit architecture, little-endian.
            guard let type = word(4, littleEndian: true), let subtype = word(8, littleEndian: true) else { return nil }
            return [(type, subtype)]
        case 0xCAFE_BABE: // Universal: a count, then 20 bytes for each.
            guard let count = word(4, littleEndian: false), (1...16).contains(count) else { return nil }
            var result: [(Int32, Int32)] = []
            for index in 0..<Int(count) {
                guard let type = word(8 + index * 20, littleEndian: false),
                      let subtype = word(12 + index * 20, littleEndian: false) else { return nil }
                result.append((type, subtype))
            }
            return result
        default: return nil
        }
    }
}

public enum StagingFailure: Error, Equatable, Sendable {
    case unsafeAncestor(String)
    case unsafeParent(String)
    case create(String, Int32)
    case source(SessionFile, String)
    case copy(SessionFile, Int32)
    case verify(String, String)
    case unexpectedEntries([String])
    case manifestFile(String)
    case remove(String, Int32)
    case notGone(String)
    case inspect(String, Int32)
    /// Not `session.` or `bin.` followed by 12 letters or digits.
    case invalidName(String)
    /// The name now refers to a different directory than the one created.
    case replaced(String)
    /// A failed step's directory (its full path) could not be shown gone.
    /// The broker keeps the recovery bundle and takes the safety stop.
    case rollbackFailed(retained: String, cause: String)
}

/// Whether a name under the staging parent exists.
public enum EntryState: Equatable, Sendable {
    case absent
    case present
}

/// A directory this broker created under the staging parent: its validated
/// name and the identity it had at creation. Deletion acts only on a
/// directory that still has that identity.
public struct OwnedDirectory: Equatable, Sendable {
    public let name: String
    let device: Int32
    let inode: UInt64

    /// `session.` or `bin.` followed by exactly 12 letters or digits.
    public static func isValidName(_ name: String) -> Bool {
        for prefix in [SessionStaging.prefix, SessionStaging.lanePrefix] {
            let head = prefix + "."
            if name.hasPrefix(head) {
                let suffix = name.utf8.dropFirst(head.utf8.count)
                return suffix.count == 12 && suffix.allSatisfy(isAlphanumeric)
            }
        }
        return false
    }
}

/// Test seams for failures the file system will not produce on demand.
struct StagingFaults {
    /// Fail every directory removal's final step with this errno.
    var removal: Int32?
    /// Fail right after making a directory with this prefix.
    var afterCreate: String?
    /// Fail to open a fresh directory with this prefix, so its identity is
    /// never known.
    var identityUnavailable: String?
}

/// The verified `.m9` directory, held open so every later step is relative to
/// the directory that was checked.
public final class StagingParent {
    public let policy: StagingPolicy
    let descriptor: Int32
    var faults = StagingFaults()

    public init(policy: StagingPolicy) throws {
        self.policy = policy
        for ancestor in policy.ancestors {
            var info = stat()
            guard lstat(ancestor, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == policy.owner,
                  info.st_mode & 0o022 == 0 else { throw StagingFailure.unsafeAncestor(ancestor) }
        }
        if mkdir(policy.parent, 0o700) == 0 {
            // Fresh: set the owner and mode explicitly, whatever the umask.
            guard chown(policy.parent, policy.owner, policy.group) == 0, chmod(policy.parent, 0o755) == 0 else {
                throw StagingFailure.create(policy.parent, errno)
            }
        } else if errno != EEXIST {
            throw StagingFailure.create(policy.parent, errno)
        }
        let fd = open(policy.parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw StagingFailure.unsafeParent(policy.parent) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == policy.owner,
              info.st_gid == policy.group, info.st_mode & 0o7777 == 0o755 else {
            close(fd)
            throw StagingFailure.unsafeParent(policy.parent)
        }
        descriptor = fd
    }

    deinit { close(descriptor) }

    public func path(_ name: String) -> String { policy.parent + "/" + name }

    /// Only for validated names; anything else is refused, never looked up.
    public func state(of name: String) throws -> EntryState {
        guard OwnedDirectory.isValidName(name) else { throw StagingFailure.invalidName(name) }
        var info = stat()
        if fstatat(descriptor, name, &info, AT_SYMLINK_NOFOLLOW) == 0 { return .present }
        if errno == ENOENT { return .absent }
        throw StagingFailure.inspect(name, errno)
    }

    /// A fresh 0700 directory named `<prefix>.<12 letters or digits>`, with
    /// its identity recorded. A later setup failure removes it through the
    /// identity-checked removal; if its identity could not even be read,
    /// nothing is removed and `rollbackFailed` names it.
    func makeDirectory(prefix: String) throws -> (OwnedDirectory, Int32) {
        var template = Array("\(prefix).XXXXXXXXXXXX".utf8CString)
        guard mkdtempat_np(descriptor, &template) != nil else { throw StagingFailure.create(prefix, errno) }
        let name = String(decoding: template.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        func retained(_ failure: StagingFailure) -> StagingFailure {
            .rollbackFailed(retained: path(name), cause: "identity unknown: \(failure)")
        }
        guard OwnedDirectory.isValidName(name) else { throw retained(.invalidName(name)) }
        let fd = faults.identityUnavailable == prefix
            ? -1 : openat(descriptor, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw retained(.create(name, faults.identityUnavailable == prefix ? EIO : errno)) }
        var info = stat()
        guard fstat(fd, &info) == 0 else {
            let code = errno
            close(fd)
            throw retained(.create(name, code))
        }
        let directory = OwnedDirectory(name: name, device: info.st_dev, inode: info.st_ino)
        guard fchown(fd, policy.owner, policy.group) == 0, faults.afterCreate != prefix else {
            let code = faults.afterCreate == prefix ? EIO : errno
            close(fd)
            throw rollback(directory, after: StagingFailure.create(name, code))
        }
        return (directory, fd)
    }

    /// True if the name is present with the recorded identity, false if it is
    /// absent; a different directory, or anything else, under that name throws.
    private func matches(_ directory: OwnedDirectory) throws -> Bool {
        var info = stat()
        guard fstatat(descriptor, directory.name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return false }
            throw StagingFailure.inspect(directory.name, errno)
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_dev == directory.device, info.st_ino == directory.inode else {
            throw StagingFailure.replaced(directory.name)
        }
        return true
    }

    /// Removes a directory this broker created, without following symlinks,
    /// then checks it is gone. Acts only on a validated name that still has
    /// the identity recorded at creation. The whole tree is walked first, so a
    /// tree past the depth bound fails with nothing deleted.
    public func remove(_ directory: OwnedDirectory) throws {
        guard OwnedDirectory.isValidName(directory.name) else { throw StagingFailure.invalidName(directory.name) }
        guard try matches(directory) else { return }
        let fd = openat(descriptor, directory.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw StagingFailure.remove(directory.name, errno) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_dev == directory.device, info.st_ino == directory.inode else {
            throw StagingFailure.replaced(directory.name)
        }
        try DirectoryTree.walk(fd, depth: 4, label: directory.name, delete: false)
        try DirectoryTree.walk(fd, depth: 4, label: directory.name, delete: true)
        if let code = faults.removal { throw StagingFailure.remove(directory.name, code) }
        // The parent is root-owned under root-owned ancestors, so only root
        // could swap the name between this check and the unlink.
        guard try matches(directory) else { return }
        guard unlinkat(descriptor, directory.name, AT_REMOVEDIR) == 0 else {
            throw StagingFailure.remove(directory.name, errno)
        }
        guard try state(of: directory.name) == .absent else { throw StagingFailure.notGone(directory.name) }
    }

    /// Removes a directory after a failed step. The original error stands if
    /// the directory is shown gone; otherwise `rollbackFailed` names it.
    func rollback(_ directory: OwnedDirectory, after failure: Error) -> Error {
        do {
            try remove(directory)
            return failure
        } catch {
            return StagingFailure.rollbackFailed(retained: path(directory.name), cause: "\(failure); removal: \(error)")
        }
    }
}

enum DirectoryTree {
    /// Entry names, `.` and `..` excluded. Reads through a duplicate so the
    /// caller's descriptor keeps its offset and stays open.
    static func names(_ fd: Int32, label: String) throws -> [String] {
        let copy = dup(fd)
        guard copy >= 0 else { throw StagingFailure.inspect(label, errno) }
        guard let stream = fdopendir(copy) else {
            let code = errno
            close(copy)
            throw StagingFailure.inspect(label, code)
        }
        defer { closedir(stream) }
        rewinddir(stream)
        var names: [String] = []
        errno = 0
        while let entry = readdir(stream) {
            let name = withUnsafeBytes(of: entry.pointee.d_name) { raw in
                String(decoding: raw.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
            }
            if name != "." && name != ".." { names.append(name) }
        }
        guard errno == 0 else { throw StagingFailure.inspect(label, errno) }
        return names.sorted()
    }

    static func walk(_ fd: Int32, depth: Int, label: String, delete: Bool) throws {
        for name in try names(fd, label: label) {
            var info = stat()
            guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else { throw StagingFailure.remove(name, errno) }
            if info.st_mode & S_IFMT == S_IFDIR {
                guard depth > 0 else { throw StagingFailure.remove(name, ELOOP) }
                let child = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard child >= 0 else { throw StagingFailure.remove(name, errno) }
                defer { close(child) }
                try walk(child, depth: depth - 1, label: name, delete: delete)
                if delete { guard unlinkat(fd, name, AT_REMOVEDIR) == 0 else { throw StagingFailure.remove(name, errno) } }
            } else if delete {
                guard unlinkat(fd, name, 0) == 0 else { throw StagingFailure.remove(name, errno) }
            }
        }
    }
}

/// One lane run's own copy: a fresh `bin.*` holding exactly the lane's files.
public struct LaneCopy: Equatable, Sendable {
    public let directory: OwnedDirectory
    public let path: String
    public let executable: String

    public var name: String { directory.name }
}

/// The broker's staging directory: itself, every manifest file, the manifest,
/// and its `work` and `logs` directories, nothing else.
public final class SessionStaging {
    public static let prefix = "session"
    public static let lanePrefix = "bin"
    public static let manifestName = "manifest.json"
    public static let workName = "work"
    public static let logsName = "logs"
    static let maximumManifestFile = SessionManifest.maximumBytes

    public let parent: StagingParent
    public let directory: OwnedDirectory
    public let manifest: SessionManifest
    /// The exact manifest bytes staged; the re-executed broker is given their
    /// digest and accepts only a staged manifest with it.
    public let manifestBytes: [UInt8]
    let descriptor: Int32

    public var name: String { directory.name }
    public var path: String { parent.path(name) }
    public var workPath: String { path + "/" + Self.workName }
    public var logsPath: String { path + "/" + Self.logsName }
    public var brokerPath: String { path + "/" + SessionFile.broker.rawValue }
    public var manifestDigest: String { Self.digest(manifestBytes) }

    private init(parent: StagingParent, directory: OwnedDirectory, manifest: SessionManifest, manifestBytes: [UInt8], descriptor: Int32) {
        self.parent = parent
        self.directory = directory
        self.manifest = manifest
        self.manifestBytes = manifestBytes
        self.descriptor = descriptor
    }

    deinit { close(descriptor) }

    static func digest(_ bytes: [UInt8]) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    /// Parses the runner's manifest bytes, stages every file they name and
    /// exactly those bytes, and checks the staged manifest parses to the same
    /// manifest. On any failure the partial directory is removed, or
    /// `rollbackFailed` names it.
    public static func create(parent: StagingParent, manifestBytes: [UInt8]) throws -> SessionStaging {
        try create(parent: parent, manifestBytes: manifestBytes, allowFixtureDNS: SessionManifest.fixtureDNSSupported)
    }

    /// Tests: stages a manifest naming the fixture DNS case before it is
    /// supported.
    static func create(parent: StagingParent, manifestBytes: [UInt8], allowFixtureDNS: Bool) throws -> SessionStaging {
        let manifest = try SessionManifest.parse(manifestBytes, allowFixtureDNS: allowFixtureDNS)
        let (directory, fd) = try parent.makeDirectory(prefix: prefix)
        let staging = SessionStaging(parent: parent, directory: directory, manifest: manifest,
                                     manifestBytes: manifestBytes, descriptor: fd)
        do {
            for file in manifest.files.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
                let entry = manifest.files[file]!
                let source = Darwin.open(entry.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                guard source >= 0 else { throw StagingFailure.source(file, "open errno \(errno)") }
                defer { close(source) }
                try FileCopy.copy(from: source, into: fd, name: file.rawValue, entry: entry, file: file, policy: parent.policy)
            }
            try FileCopy.write(manifestBytes, into: fd, name: manifestName, mode: 0o444, policy: parent.policy)
            for name in [workName, logsName] {
                guard mkdirat(fd, name, 0o700) == 0 else { throw StagingFailure.create(name, errno) }
                let child = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard child >= 0 else { throw StagingFailure.create(name, errno) }
                defer { close(child) }
                guard fchown(child, parent.policy.owner, parent.policy.group) == 0, fchmod(child, 0o700) == 0 else {
                    throw StagingFailure.create(name, errno)
                }
            }
            guard fchmod(fd, 0o755) == 0 else { throw StagingFailure.create(directory.name, errno) }
            try staging.verify()
            let staged = try FileCopy.readSmall(in: fd, name: manifestName, limit: maximumManifestFile, policy: parent.policy)
            guard (try? SessionManifest.parse(staged, allowFixtureDNS: allowFixtureDNS)) == manifest else {
                throw StagingFailure.manifestFile("staged copy differs")
            }
        } catch {
            throw parent.rollback(directory, after: error)
        }
        return staging
    }

    /// The re-executed broker's view. The manifest comes from the staged copy,
    /// never from the runner, and must have the digest the staging broker
    /// passed; then everything is verified before use.
    public static func open(parent: StagingParent, name: String, manifestDigest: String) throws -> SessionStaging {
        guard OwnedDirectory.isValidName(name), name.hasPrefix(prefix + ".") else { throw StagingFailure.invalidName(name) }
        let fd = openat(parent.descriptor, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw StagingFailure.unsafeParent(name) }
        let bytes: [UInt8]
        let manifest: SessionManifest
        var info = stat()
        do {
            guard fstat(fd, &info) == 0 else { throw StagingFailure.inspect(name, errno) }
            bytes = try FileCopy.readSmall(in: fd, name: manifestName, limit: maximumManifestFile, policy: parent.policy)
            guard digest(bytes) == manifestDigest else { throw StagingFailure.manifestFile("digest") }
            do { manifest = try SessionManifest.parse(bytes) } catch { throw StagingFailure.manifestFile("\(error)") }
        } catch {
            close(fd)
            throw error
        }
        let directory = OwnedDirectory(name: name, device: info.st_dev, inode: info.st_ino)
        let staging = SessionStaging(parent: parent, directory: directory, manifest: manifest, manifestBytes: bytes, descriptor: fd)
        try staging.verify()
        return staging
    }

    var expectedEntries: [String] {
        (manifest.files.keys.map(\.rawValue) + [Self.manifestName, Self.workName, Self.logsName]).sorted()
    }

    /// Runs before every step: the directory's owner and mode, exactly the
    /// expected entries, every staged file against the manifest, and the
    /// staged manifest still the exact bytes this session runs.
    public func verify() throws {
        // Never a `bin.*` name: the lane would accept such a directory and
        // empty it when it finishes.
        guard name.hasPrefix(Self.prefix + "."), !name.hasPrefix(Self.lanePrefix + ".") else {
            throw StagingFailure.verify(name, "staging name")
        }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_uid == parent.policy.owner, info.st_gid == parent.policy.group,
              info.st_mode & 0o7777 == 0o755 else { throw StagingFailure.verify(name, "directory owner or mode") }
        let names = try DirectoryTree.names(descriptor, label: name)
        guard names == expectedEntries else { throw StagingFailure.unexpectedEntries(names) }
        for (file, entry) in manifest.files {
            try FileCopy.verify(in: descriptor, name: file.rawValue, entry: entry, mode: 0o555, policy: parent.policy)
            let identifiers = parent.policy.signingIdentifiers(path + "/" + file.rawValue) ?? []
            guard !identifiers.isEmpty, identifiers.allSatisfy({ StagedIdentity.matches($0, name: file.rawValue) }) else {
                throw StagingFailure.verify(file.rawValue, "signing identifier \(identifiers.isEmpty ? "missing" : identifiers.joined(separator: ", "))")
            }
        }
        let staged = try FileCopy.readSmall(in: descriptor, name: Self.manifestName, limit: Self.maximumManifestFile, policy: parent.policy)
        guard staged == manifestBytes else { throw StagingFailure.manifestFile("staged copy differs") }
        for subdirectory in [Self.workName, Self.logsName] {
            guard fstatat(descriptor, subdirectory, &info, AT_SYMLINK_NOFOLLOW) == 0, info.st_mode & S_IFMT == S_IFDIR,
                  info.st_uid == parent.policy.owner, info.st_mode & 0o7777 == 0o700 else {
                throw StagingFailure.verify(subdirectory, "directory owner or mode")
            }
        }
    }

    /// A fresh `bin.*` beside the staging directory holding exactly the lane's
    /// files, copied from this staging and verified in place. Only the broker
    /// can enforce "exactly": the lane checks just the names it needs. On any
    /// failure the copy is removed, or `rollbackFailed` names it.
    public func makeLaneCopy(for lane: LaneInvocation) throws -> LaneCopy {
        try verify()
        let (directory, fd) = try parent.makeDirectory(prefix: Self.lanePrefix)
        defer { close(fd) }
        do {
            for file in lane.files {
                let entry = manifest.files[file]!
                let source = openat(descriptor, file.rawValue, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                guard source >= 0 else { throw StagingFailure.source(file, "staged open errno \(errno)") }
                defer { close(source) }
                try FileCopy.copy(from: source, into: fd, name: file.rawValue, entry: entry, file: file, policy: parent.policy)
            }
            guard fchmod(fd, 0o755) == 0 else { throw StagingFailure.create(directory.name, errno) }
            let names = try DirectoryTree.names(fd, label: directory.name)
            guard names == lane.files.map(\.rawValue).sorted() else { throw StagingFailure.unexpectedEntries(names) }
            for file in lane.files {
                try FileCopy.verify(in: fd, name: file.rawValue, entry: manifest.files[file]!, mode: 0o555, policy: parent.policy)
            }
        } catch {
            throw parent.rollback(directory, after: error)
        }
        let path = parent.path(directory.name)
        return LaneCopy(directory: directory, path: path, executable: path + "/" + lane.executable.rawValue)
    }

    /// Removes the staging directory and checks it is gone. Only after a
    /// verified cleanup; a failure here is the safety stop.
    public func remove() throws { try parent.remove(directory) }
}

private func isAlphanumeric(_ byte: UInt8) -> Bool {
    (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")) || (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
        || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
}

enum FileCopy {
    static let chunkBytes = 64 * 1024

    /// Copies exactly `entry.size` bytes into a new file, sets owner and 0555,
    /// then verifies the destination: the digest covers the bytes root runs.
    static func copy(from source: Int32, into directory: Int32, name: String, entry: ManifestEntry,
                     file: SessionFile, policy: StagingPolicy) throws {
        var info = stat()
        guard fstat(source, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw StagingFailure.source(file, "not a regular file") }
        guard Int(info.st_size) == entry.size else { throw StagingFailure.source(file, "size \(info.st_size)") }
        let destination = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard destination >= 0 else { throw StagingFailure.copy(file, errno) }
        defer { close(destination) }
        var buffer = [UInt8](repeating: 0, count: chunkBytes)
        var total = 0
        while true {
            let got = buffer.withUnsafeMutableBytes { read(source, $0.baseAddress, chunkBytes) }
            if got < 0 && errno == EINTR { continue }
            guard let got = IOCount.checked(got, offered: chunkBytes) else { throw StagingFailure.copy(file, errno) }
            if got == 0 { break }
            total += got
            guard total <= entry.size else { throw StagingFailure.source(file, "grew while copying") }
            try writeAll(destination, buffer, count: got, file: file)
        }
        guard total == entry.size else { throw StagingFailure.source(file, "shrank while copying") }
        guard fchown(destination, policy.owner, policy.group) == 0, fchmod(destination, 0o555) == 0 else {
            throw StagingFailure.copy(file, errno)
        }
        try verify(in: directory, name: name, entry: entry, mode: 0o555, policy: policy)
    }

    static func write(_ bytes: [UInt8], into directory: Int32, name: String, mode: mode_t, policy: StagingPolicy) throws {
        let fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw StagingFailure.manifestFile("create errno \(errno)") }
        defer { close(fd) }
        var offset = 0
        while offset < bytes.count {
            let wrote = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            guard let wrote = IOCount.checked(wrote, offered: bytes.count - offset), wrote > 0 else {
                throw StagingFailure.manifestFile("write errno \(errno)")
            }
            offset += wrote
        }
        guard fchown(fd, policy.owner, policy.group) == 0, fchmod(fd, mode) == 0 else {
            throw StagingFailure.manifestFile("owner errno \(errno)")
        }
    }

    private static func writeAll(_ fd: Int32, _ buffer: [UInt8], count: Int, file: SessionFile) throws {
        var offset = 0
        while offset < count {
            let wrote = buffer[offset..<count].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            guard let wrote = IOCount.checked(wrote, offered: count - offset), wrote > 0 else {
                throw StagingFailure.copy(file, errno)
            }
            offset += wrote
        }
    }

    static func checkMetadata(_ fd: Int32, name: String, mode: mode_t, policy: StagingPolicy) throws {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == policy.owner,
              info.st_gid == policy.group, info.st_mode & 0o7777 == mode, info.st_nlink == 1 else {
            throw StagingFailure.verify(name, "owner, mode, type or links")
        }
    }

    static func verify(in directory: Int32, name: String, entry: ManifestEntry, mode: mode_t, policy: StagingPolicy) throws {
        let fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw StagingFailure.verify(name, "open errno \(errno)") }
        defer { close(fd) }
        try checkMetadata(fd, name: name, mode: mode, policy: policy)
        do { try FileDigest.verify(descriptor: fd, against: entry) } catch {
            throw StagingFailure.verify(name, "\(error)")
        }
    }

    static func readSmall(in directory: Int32, name: String, limit: Int, policy: StagingPolicy) throws -> [UInt8] {
        let fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw StagingFailure.manifestFile("open errno \(errno)") }
        defer { close(fd) }
        do { try checkMetadata(fd, name: name, mode: 0o444, policy: policy) } catch {
            throw StagingFailure.manifestFile("owner, mode, type or links")
        }
        var bytes: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let got = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if got < 0 && errno == EINTR { continue }
            guard let got = IOCount.checked(got, offered: buffer.count) else {
                throw StagingFailure.manifestFile("read errno \(errno)")
            }
            if got == 0 { break }
            bytes += buffer[..<got]
            guard bytes.count <= limit else { throw StagingFailure.manifestFile("oversize") }
        }
        return bytes
    }
}
