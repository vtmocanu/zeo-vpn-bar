import Darwin
import Foundation

/// Tells copies of the app that run at the same time about each other, for the
/// one step that cannot be taken back: removing keys that seem to be left over.
///
/// Every copy holds a shared lock on one file from the moment it has read its
/// profiles for as long as it runs. Keys are
/// removed only under an exclusive one, so never while another copy can still
/// save an import or a list of profiles that it read earlier. The system lets go
/// of a lock when its program ends, however it ends. A version of Zeo without
/// this lock, or a person who replaces a file, is not seen.
public final class OpenVPNPresence: @unchecked Sendable {
    private let paths: ProfileStorePaths
    private let lock = NSLock()
    private var file: Int32 = -1
    private var isAnnounced = false

    public init(paths: ProfileStorePaths) { self.paths = paths }

    deinit { if file >= 0 { close(file) } }

    /// False while another copy removes keys, or when the lock cannot be had.
    /// Before an import it makes the folder; otherwise a missing one has nothing
    /// to protect.
    public func announce(makingFolder: Bool = false) -> Bool {
        lock.withLock {
            guard !isAnnounced else { return true }
            if makingFolder, (try? POSIXFile.ensureDirectory(paths.storeDirectory)) == nil { return false }
            return hold(LOCK_SH)
        }
    }

    /// True when no other copy runs. None can announce itself then until
    /// ``endAlone()``.
    public func beginAlone() -> Bool {
        lock.withLock {
            if hold(LOCK_EX) { return true }
            // A refused change can cost the lock that was held.
            isAnnounced = false
            _ = hold(LOCK_SH)
            return false
        }
    }

    public func endAlone() { lock.withLock { _ = hold(LOCK_SH) } }

    private func hold(_ kind: Int32) -> Bool {
        if file < 0 {
            file = paths.openVPNLockFile.withUnsafeFileSystemRepresentation { path in
                guard let path else { return -1 }
                return open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
            }
        }
        guard file >= 0, flock(file, kind | LOCK_NB) == 0 else { return false }
        isAnnounced = true
        return true
    }
}

extension ProfileStore {
    public nonisolated func openVPNPresence() -> OpenVPNPresence { OpenVPNPresence(paths: paths) }
}
