import Darwin
import Foundation

/// The folder of one demo, in a private folder that the app uses for nothing
/// else. A file in it says that the app made it, and stays locked while the demo
/// runs, so that a later start can tell what a crash or a quit left behind.
final class DemoFolder: Sendable {
    static let rootName = "io.github.vtmocanu.zeo-vpn-bar.demo"
    static let prefix = "demo-"
    static let markerName = "marker"
    static let marker = Data("Zeo VPN Bar example data 1\n".utf8)
    private static let rootLockName = "lock"

    let url: URL
    private let lock: Int32

    /// Makes one as soon as no clean-up or other app is busy there. Waits for
    /// that for `limit`, without blocking a thread.
    static func make(in place: URL, limit: Duration = .seconds(2)) async throws -> DemoFolder {
        let end = ContinuousClock.now.advanced(by: limit)
        while true {
            do { return try DemoFolder(in: place) } catch let error as POSIXError where error.code == .EWOULDBLOCK && ContinuousClock.now < end {
                try await Task.sleep(for: .milliseconds(20))
            }
        }
    }

    /// Makes a new private folder below `place`. Fails at once with
    /// `EWOULDBLOCK` while another holds the lock of all demos.
    init(in place: URL = FileManager.default.temporaryDirectory) throws {
        let root = try Root(in: place, creates: true)
        // Held until the folder's own lock is taken, so that no clean-up sees it before.
        defer { root.unlock() }
        url = root.url.appendingPathComponent(Self.prefix + UUID().uuidString, isDirectory: true)
        guard mkdir(url.path, 0o700) == 0 else { throw Self.failure() }
        lock = open(url.path + "/" + Self.markerName, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0,
              Self.marker.withUnsafeBytes({ write(lock, $0.baseAddress, $0.count) }) == Self.marker.count else {
            let error = Self.failure()
            if lock >= 0 { close(lock) }
            try? FileManager.default.removeItem(at: url)
            throw error
        }
    }

    deinit { close(lock) }

    func remove() { try? FileManager.default.removeItem(at: url) }

    /// Removes the app's own folders below `place` that no running app uses.
    /// What does not carry the marker is left alone. Does nothing while another
    /// app is busy there; a later start does it.
    static func removeLeftOvers(in place: URL = FileManager.default.temporaryDirectory) {
        guard let root = try? Root(in: place, creates: false) else { return }
        defer { root.unlock() }
        for name in (try? FileManager.default.contentsOfDirectory(atPath: root.url.path)) ?? [] {
            guard name.hasPrefix(prefix), UUID(uuidString: String(name.dropFirst(prefix.count))) != nil else { continue }
            let folder = root.url.appendingPathComponent(name, isDirectory: true)
            guard isOwnFolder(folder) else { continue }
            let file = open(folder.path + "/" + markerName, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard file >= 0 else { continue }
            defer { close(file) }
            guard flock(file, LOCK_EX | LOCK_NB) == 0 else { continue }
            var bytes = [UInt8](repeating: 0, count: marker.count + 1)
            guard read(file, &bytes, bytes.count) == marker.count, Data(bytes.dropLast()) == marker else { continue }
            try? FileManager.default.removeItem(at: folder)
        }
    }

    /// A real folder of this user that nobody else can use.
    private static func isOwnFolder(_ url: URL) -> Bool {
        var status = stat()
        return lstat(url.path, &status) == 0 && status.st_mode & S_IFMT == S_IFDIR && status.st_uid == geteuid() && status.st_mode & 0o077 == 0
    }

    private static func failure() -> POSIXError { POSIXError(.init(rawValue: errno) ?? .EIO) }

    /// The folder of all demos, locked: only one app at a time makes or cleans up.
    private struct Root {
        let url: URL
        private let lock: Int32

        init(in place: URL, creates: Bool) throws {
            url = place.appendingPathComponent(rootName, isDirectory: true)
            if creates, mkdir(url.path, 0o700) != 0, errno != EEXIST { throw failure() }
            guard isOwnFolder(url) else { throw POSIXError(.EPERM) }
            lock = open(url.path + "/" + rootLockName, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
            guard lock >= 0 else { throw failure() }
            guard flock(lock, LOCK_EX | LOCK_NB) == 0 else {
                let error = failure()
                close(lock)
                throw error
            }
        }

        func unlock() { close(lock) }
    }
}
