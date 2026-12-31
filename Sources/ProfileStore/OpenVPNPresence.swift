import Darwin
import Foundation

/// Tells copies of the app that run at the same time about each other, for the
/// one step that cannot be taken back: removing keys that seem to be left over.
///
/// Every copy takes a shared lock on one file before it reads the profiles and
/// keeps it for as long as it runs. Keys are removed only under an exclusive one,
/// so never while another copy can still save an import, or a list of profiles
/// that it read earlier. The system lets go of a lock when its program ends,
/// however it ends. A version of Zeo without this lock, or a person who replaces
/// a file, is not seen.
public final class OpenVPNPresence: @unchecked Sendable {
    enum Answer: Equatable {
        case announced
        /// Another copy removes keys now.
        case busy
        /// No folder yet, or the file cannot be used now. The profiles can be
        /// read, but not changed before the lock is there.
        case unavailable
    }

    private let paths: ProfileStorePaths
    private let lock = NSLock()
    private var file: Int32 = -1
    private var isHeld = false
    private var wasLost = false

    public init(paths: ProfileStorePaths) { self.paths = paths }

    deinit { if file >= 0 { close(file) } }

    /// The lock was held and is gone, so what was read may be out of date.
    var isLost: Bool { lock.withLock { wasLost } }

    func announce() -> Answer {
        lock.withLock { isHeld ? .announced : hold(LOCK_SH) }
    }

    /// Before a change, which needs the folder anyway.
    public func announceForImport() -> Bool {
        guard (try? POSIXFile.ensureDirectory(paths.storeDirectory)) != nil else { return false }
        return announce() == .announced
    }

    /// True when no other copy runs. None can announce itself then until
    /// ``endAlone()``.
    public func beginAlone() -> Bool {
        lock.withLock {
            let hadIt = isHeld
            if hold(LOCK_EX) == .announced { return true }
            // macOS keeps the shared lock when it refuses the exclusive one.
            // Taking it again proves that.
            isHeld = false
            if hold(LOCK_SH) != .announced, hadIt { wasLost = true }
            return false
        }
    }

    public func endAlone() {
        lock.withLock { if hold(LOCK_SH) != .announced { (isHeld, wasLost) = (false, true) } }
    }

    private func hold(_ kind: Int32) -> Answer {
        if file < 0 {
            file = paths.openVPNLockFile.withUnsafeFileSystemRepresentation { path in
                guard let path else { return -1 }
                return open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
            }
        }
        guard file >= 0 else { return .unavailable }
        guard flock(file, kind | LOCK_NB) == 0 else { return errno == EWOULDBLOCK ? .busy : .unavailable }
        isHeld = true
        return .announced
    }
}

extension ProfileStore {
    /// Before ``load()``: gives another copy time to finish removing keys, which
    /// takes moments. After ten seconds the load itself refuses.
    public func waitForOtherCopies() async {
        for _ in 0..<100 where presence?.announce() == .busy {
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
        }
    }
}
