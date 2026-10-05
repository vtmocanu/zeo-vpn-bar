#if DEBUG
import CryptoKit
import Darwin
import Foundation

enum LaneFileFailure: String, Error { case open, unsafe, copy, changed, cleanup }

enum LaneFiles {
    static func digest(_ descriptor: Int32) throws -> SHA256.Digest {
        guard lseek(descriptor, 0, SEEK_SET) == 0 else { throw LaneFileFailure.open }
        var hash = SHA256()
        var storage = [UInt8](repeating: 0, count: 65_536)
        var total = 0
        while true {
            let count = storage.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw LaneFileFailure.open }
            if count == 0 { return hash.finalize() }
            total += count
            guard total <= 64 * 1_024 * 1_024 else { throw LaneFileFailure.unsafe }
            hash.update(data: storage.prefix(count))
        }
    }

    static func openExecutable(_ path: String, invokingUID: UInt32) throws -> Int32 {
        let fd = Darwin.open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard fd >= 0 else { throw LaneFileFailure.open }
        do {
            var info = stat()
            guard fstat(fd, &info) == 0 else { throw LaneFileFailure.open }
            try validateExecutable(owner: info.st_uid, mode: info.st_mode, invokingUID: invokingUID)
            return fd
        } catch { Darwin.close(fd); throw error }
    }

    static func copy(from input: Int32, to output: Int32) throws {
        guard lseek(input, 0, SEEK_SET) == 0 else { throw LaneFileFailure.copy }
        var storage = [UInt8](repeating: 0, count: 65_536)
        var total = 0
        while true {
            let count = storage.withUnsafeMutableBytes { Darwin.read(input, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw LaneFileFailure.copy }
            if count == 0 { return }
            total += count
            guard total <= 64 * 1_024 * 1_024 else { throw LaneFileFailure.unsafe }
            try storage.withUnsafeBytes { bytes in
                var offset = 0
                while offset < count {
                    let written = Darwin.write(output, bytes.baseAddress!.advanced(by: offset), count - offset)
                    if written < 0 && errno == EINTR { continue }
                    guard written > 0 else { throw LaneFileFailure.copy }
                    offset += written
                }
            }
        }
    }

    /// Remove only entries beneath an already-owned directory descriptor.
    /// No link is followed, byte names are preserved, and crossing a device
    /// boundary fails closed. A concurrent rename may make cleanup fail, but
    /// cannot redirect a recursive walk through a symlink outside the lane.
    static func emptyDirectory(_ descriptor: Int32) throws {
        var remaining = 4_096
        try emptyDirectory(descriptor, remaining: &remaining, depth: 0)
    }

    private static func emptyDirectory(_ descriptor: Int32, remaining: inout Int, depth: Int) throws {
        guard depth < 64 else { throw LaneFileFailure.cleanup }
        var parent = stat()
        guard fstat(descriptor, &parent) == 0 else { throw LaneFileFailure.cleanup }
        let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 6)
        guard copy >= 0 else { throw LaneFileFailure.cleanup }
        guard let stream = fdopendir(copy) else { Darwin.close(copy); throw LaneFileFailure.cleanup }
        defer { closedir(stream) }
        rewinddir(stream)
        while true {
            errno = 0
            guard let entry = readdir(stream) else {
                guard errno == 0 else { throw LaneFileFailure.cleanup }
                break
            }
            let bytes = withUnsafeBytes(of: entry.pointee.d_name) { Array($0.prefix(Int(entry.pointee.d_namlen))) }
            if bytes == [46] || bytes == [46, 46] { continue }
            guard remaining > 0 else { throw LaneFileFailure.cleanup }
            remaining -= 1
            let name = bytes.map { CChar(bitPattern: $0) } + [0]
            try name.withUnsafeBufferPointer { buffer in
                var info = stat()
                if fstatat(descriptor, buffer.baseAddress!, &info, AT_SYMLINK_NOFOLLOW) != 0 {
                    if errno == ENOENT { return }
                    throw LaneFileFailure.cleanup
                }
                if info.st_mode & S_IFMT == S_IFDIR {
                    guard info.st_dev == parent.st_dev else { throw LaneFileFailure.cleanup }
                    let child = openat(descriptor, buffer.baseAddress!, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                    guard child >= 0 else { throw LaneFileFailure.cleanup }
                    defer { Darwin.close(child) }
                    var opened = stat()
                    guard fstat(child, &opened) == 0, opened.st_dev == info.st_dev,
                          opened.st_ino == info.st_ino else { throw LaneFileFailure.cleanup }
                    try emptyDirectory(child, remaining: &remaining, depth: depth + 1)
                    guard unlinkat(descriptor, buffer.baseAddress!, AT_REMOVEDIR) == 0 else { throw LaneFileFailure.cleanup }
                } else {
                    guard unlinkat(descriptor, buffer.baseAddress!, 0) == 0 else { throw LaneFileFailure.cleanup }
                }
            }
        }
    }
}

final class RootLaneFiles {
    let path: String
    private let descriptor: Int32
    private var cleaned = false
    private var probeDigest: SHA256.Digest?
    var probePath: String { path + "/probe" }
    var storePath: String { path + "/store" }
    var desktopPath: String { path + "/desktop" }

    init(identity: InvokingIdentity) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        try RootPreflight.verifyParent()
        var template = Array("/private/var/run/zeo-vpn-m9.XXXXXX".utf8).map { CChar(bitPattern: $0) } + [0]
        guard mkdtemp(&template) != nil else { throw LaneFileFailure.open }
        let created = String(decoding: template.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let fd = Darwin.open(created, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard fd >= 0 else {
            guard rmdir(created) == 0 else { throw LaneFileFailure.cleanup }
            throw LaneFileFailure.open
        }
        do {
            guard fchown(fd, 0, 0) == 0, fchmod(fd, 0o755) == 0,
                  mkdirat(fd, "desktop", 0o700) == 0 else { throw LaneFileFailure.open }
            let desktop = openat(fd, "desktop", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard desktop >= 0 else { throw LaneFileFailure.open }
            defer { Darwin.close(desktop) }
            guard fchown(desktop, identity.uid, identity.gid) == 0, fchmod(desktop, 0o700) == 0 else { throw LaneFileFailure.open }
        } catch {
            let original = error
            defer { Darwin.close(fd) }
            try LaneFiles.emptyDirectory(fd)
            guard rmdir(created) == 0 else { throw LaneFileFailure.cleanup }
            throw original
        }
        path = created
        descriptor = fd
    }

    deinit { Darwin.close(descriptor) }

    func copyProbe(from source: String, invokingUID: UInt32) throws {
        let input = try LaneFiles.openExecutable(source, invokingUID: invokingUID)
        defer { Darwin.close(input) }
        let output = openat(descriptor, "probe", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o555)
        guard output >= 0 else { throw LaneFileFailure.copy }
        defer { Darwin.close(output) }
        let before = try LaneFiles.digest(input)
        try LaneFiles.copy(from: input, to: output)
        guard fchown(output, 0, 0) == 0, fchmod(output, 0o555) == 0, fsync(output) == 0,
              try LaneFiles.digest(output) == before, try LaneFiles.digest(input) == before else { throw LaneFileFailure.changed }
        probeDigest = before
    }

    func verifyProbe(source: String, invokingUID: UInt32) throws {
        guard !cleaned, let probeDigest else { throw LaneFileFailure.changed }
        let sourceFD = try LaneFiles.openExecutable(source, invokingUID: invokingUID)
        defer { Darwin.close(sourceFD) }
        let probeFD = try LaneFiles.openExecutable(probePath, invokingUID: invokingUID)
        defer { Darwin.close(probeFD) }
        var info = stat()
        guard fstat(probeFD, &info) == 0, info.st_uid == 0, info.st_gid == 0,
              info.st_mode & 0o7777 == 0o555,
              try LaneFiles.digest(probeFD) == probeDigest, try LaneFiles.digest(sourceFD) == probeDigest else {
            throw LaneFileFailure.changed
        }
    }

    /// Caller first proves its children/engines/interfaces are gone. Failure
    /// is reported; it is never silently converted into a clean run.
    func cleanUp() throws {
        if cleaned { return }
        try LaneFiles.emptyDirectory(descriptor)
        guard rmdir(path) == 0 else { throw LaneFileFailure.cleanup }
        cleaned = true
    }
}
#endif
