import Darwin
import Foundation

/// The folder of one demo. A file in it stays locked while the demo runs, so
/// that a later start can tell a folder that a crash left from one in use.
final class DemoFolder: Sendable {
    static let prefix = "zeo-vpn-bar-demo-"
    private static let lockName = "lock"

    let url: URL
    private let lock: Int32

    /// Makes a new private folder in `place`.
    init(in place: URL = FileManager.default.temporaryDirectory) throws {
        url = place.appendingPathComponent(Self.prefix + UUID().uuidString, isDirectory: true)
        guard mkdir(url.path, 0o700) == 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
        lock = open(url.path + "/" + Self.lockName, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            let code = POSIXErrorCode(rawValue: errno) ?? .EIO
            if lock >= 0 { close(lock) }
            try? FileManager.default.removeItem(at: url)
            throw POSIXError(code)
        }
    }

    deinit { close(lock) }

    func remove() { try? FileManager.default.removeItem(at: url) }

    /// Removes what a crash left in `place`: real folders of this user with this
    /// name, whose lock is free. One without a lock file is left alone: another
    /// copy of the app can be making it right now.
    static func removeLeftOvers(in place: URL = FileManager.default.temporaryDirectory) {
        for name in (try? FileManager.default.contentsOfDirectory(atPath: place.path)) ?? [] {
            guard name.hasPrefix(prefix), UUID(uuidString: String(name.dropFirst(prefix.count))) != nil else { continue }
            let folder = place.appendingPathComponent(name, isDirectory: true)
            var status = stat()
            guard lstat(folder.path, &status) == 0, status.st_mode & S_IFMT == S_IFDIR, status.st_uid == geteuid() else { continue }
            let lock = open(folder.path + "/" + lockName, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
            guard lock >= 0 else { continue }
            defer { close(lock) }
            if flock(lock, LOCK_EX | LOCK_NB) == 0 { try? FileManager.default.removeItem(at: folder) }
        }
    }
}
