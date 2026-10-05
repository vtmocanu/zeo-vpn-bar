#if DEBUG
import Darwin
import Foundation
import RunnerTrust

/// Freeze the three user-built executables before the root invocation. This
/// protects them after installation, not the provenance of the source build.
final class RootInstalledProducts {
    let directory: String
    let runner: URL
    private let descriptor: Int32
    private var cleaned = false
    static let names = ["ZeoVPNPrivilegedLane", "ZeoVPNPrivilegedGatewayFixture", RunnerCodeIdentity.runnerIdentifier]

    static func validatePath(_ path: String) throws {
        let prefix = "/private/var/run/zeo-vpn-m9-bin."
        guard path.hasPrefix(prefix) else { throw GuardFailure.executableUnsafe }
        let suffix = path.dropFirst(prefix.count)
        guard (6...32).contains(suffix.utf8.count), suffix.utf8.allSatisfy({
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
        }) else { throw GuardFailure.executableUnsafe }
    }

    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.executableUnsafe }
        let executable = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let url = URL(fileURLWithPath: executable)
        guard url.lastPathComponent == Self.names[0] else { throw GuardFailure.executableUnsafe }
        let directory = url.deletingLastPathComponent().path
        try Self.validatePath(directory)
        try RootPreflight.verifyParent()
        let fd = Darwin.open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard fd >= 0 else { throw GuardFailure.executableUnsafe }
        do {
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_gid == 0,
                  info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o7777 == 0o755 else { throw GuardFailure.executableUnsafe }
            for name in Self.names {
                let file = openat(fd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
                guard file >= 0 else { throw GuardFailure.executableUnsafe }
                defer { Darwin.close(file) }
                var metadata = stat()
                guard fstat(file, &metadata) == 0, metadata.st_uid == 0, metadata.st_gid == 0,
                      metadata.st_mode & S_IFMT == S_IFREG, metadata.st_mode & 0o7777 == 0o555,
                      metadata.st_nlink == 1 else { throw GuardFailure.executableUnsafe }
            }
        } catch { Darwin.close(fd); throw error }
        self.directory = directory
        runner = URL(fileURLWithPath: directory).appendingPathComponent(Self.names[2])
        descriptor = fd
    }
    deinit { Darwin.close(descriptor) }

    func cleanUp() throws {
        if cleaned { return }
        try LaneFiles.emptyDirectory(descriptor)
        guard rmdir(directory) == 0 else { throw LaneFileFailure.cleanup }
        cleaned = true
    }

    static func selfTest() throws {
        try validatePath("/private/var/run/zeo-vpn-m9-bin.ABC123")
        for invalid in ["/tmp/zeo-vpn-m9-bin.ABC123", "/private/var/run/zeo-vpn-m9-bin.ABC123/child",
                        "/private/var/run/zeo-vpn-m9-bin...", "/private/var/run/zeo-vpn-m9-bin.ABC123\0"] {
            do { try validatePath(invalid); throw GuardFailure.buildProductMissing }
            catch GuardFailure.executableUnsafe {}
        }
        do { _ = try Self(); throw GuardFailure.buildProductMissing }
        catch GuardFailure.rootRequired {}
    }
}
#endif
