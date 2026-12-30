#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol

enum RootNetworkSpikeFailure: String, Error { case manifest, unsafeManifest, protocolViolation, worker, baseline, cleanup, lookupClientRefused, lookupClientFailed }
extension RootNetworkSpikeFailure: LaneReportableFailure {}

/// A fixed root-owned run directory, addressed only by a validated nonce.
/// Descriptor-relative access refuses links. Atomic replacement and fsync
/// finish before the supervisor sends any mutation permission to its worker.
final class RootNetworkSpikeManifestFile {
    let nonce: NetworkSpikeNonce
    private let directory: Int32
    private var lastBytes: Data?

    init(nonce: NetworkSpikeNonce, create: Bool) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        try RootPreflight.verifyParent()
        let parent = Darwin.open(RootLanePaths.directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard parent >= 0 else { throw RootNetworkSpikeFailure.manifest }
        defer { Darwin.close(parent) }
        let name = "network." + nonce.label
        if create {
            guard mkdirat(parent, name, 0o700) == 0, fsync(parent) == 0 else { throw RootNetworkSpikeFailure.manifest }
        }
        let fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw RootNetworkSpikeFailure.manifest }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_gid == 0, info.st_mode & 0o7777 == 0o700 else {
            Darwin.close(fd); throw RootNetworkSpikeFailure.unsafeManifest
        }
        self.nonce = nonce; directory = fd
    }
    deinit { Darwin.close(directory) }

    func load() throws -> NetworkSpikeManifest {
        let bytes = try readCurrent()
        let manifest = try NetworkSpikeManifest.decode(bytes)
        guard manifest.nonce == nonce else { throw RootNetworkSpikeFailure.unsafeManifest }
        lastBytes = bytes
        return manifest
    }

    func save(_ manifest: NetworkSpikeManifest) throws {
        guard manifest.nonce == nonce else { throw RootNetworkSpikeFailure.unsafeManifest }
        let bytes = try manifest.encoded()
        if let lastBytes {
            guard try readCurrent() == lastBytes else { throw RootNetworkSpikeFailure.unsafeManifest }
        } else {
            var info = stat()
            guard fstatat(directory, "manifest.json", &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else {
                throw RootNetworkSpikeFailure.unsafeManifest
            }
        }
        let pending = "pending." + UUID().uuidString
        let fd = openat(directory, pending, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw RootNetworkSpikeFailure.manifest }
        defer { Darwin.close(fd) }
        var created = stat()
        guard fstat(fd, &created) == 0 else { throw RootNetworkSpikeFailure.manifest }
        var renamed = false
        defer {
            if !renamed {
                var current = stat()
                if fstatat(directory, pending, &current, AT_SYMLINK_NOFOLLOW) == 0,
                   current.st_dev == created.st_dev, current.st_ino == created.st_ino {
                    _ = unlinkat(directory, pending, 0)
                }
            }
        }
        guard fchown(fd, 0, 0) == 0, fchmod(fd, 0o600) == 0 else { throw RootNetworkSpikeFailure.manifest }
        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw RootNetworkSpikeFailure.manifest }
                offset += count
            }
        }
        guard fsync(fd) == 0 else { throw RootNetworkSpikeFailure.manifest }
        // Recheck after disk I/O, before replacing the known manifest.
        if let lastBytes {
            guard try readCurrent() == lastBytes else { throw RootNetworkSpikeFailure.unsafeManifest }
        } else {
            var info = stat()
            guard fstatat(directory, "manifest.json", &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT else {
                throw RootNetworkSpikeFailure.unsafeManifest
            }
        }
        guard renameat(directory, pending, directory, "manifest.json") == 0 else { throw RootNetworkSpikeFailure.manifest }
        renamed = true
        lastBytes = bytes
        guard fsync(directory) == 0 else { throw RootNetworkSpikeFailure.manifest }
    }

    private func readCurrent() throws -> Data {
        let fd = openat(directory, "manifest.json", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw RootNetworkSpikeFailure.manifest }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0, info.st_gid == 0,
              info.st_mode & 0o7777 == 0o600, info.st_nlink == 1, info.st_size > 0,
              info.st_size <= NetworkSpikeManifest.maximumBytes else { throw RootNetworkSpikeFailure.unsafeManifest }
        var data = Data(count: Int(info.st_size))
        try data.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.read(fd, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw RootNetworkSpikeFailure.manifest }
                offset += count
            }
        }
        var extra: UInt8 = 0
        var count: Int
        repeat { count = Darwin.read(fd, &extra, 1) } while count < 0 && errno == EINTR
        guard count == 0 else { throw RootNetworkSpikeFailure.unsafeManifest }
        return data
    }
}
#endif
