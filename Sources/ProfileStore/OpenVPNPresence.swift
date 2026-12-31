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
///
/// A second file lets only one copy at a time save an import, from its keys to
/// the servers in the profile, so two imports never mix.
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
    private var importFile: Int32 = -1
    /// An import, and a deletion that began during it. The last one lets go.
    private var importHolders = 0

    public init(paths: ProfileStorePaths) { self.paths = paths }

    deinit {
        for held in [file, importFile] where held >= 0 { Self.release(held) }
    }

    /// The lock was held and is gone, so what was read may be out of date.
    var isLost: Bool { lock.withLock { wasLost } }

    func announce() -> Answer {
        lock.withLock { isHeld ? .announced : hold(LOCK_SH) }
    }

    /// Before a change, which needs the folder anyway.
    func announceForChange() -> Bool {
        guard (try? POSIXFile.ensureDirectory(paths.storeDirectory)) != nil else { return false }
        return announce() == .announced
    }

    public enum ImportStart: Equatable, Sendable {
        case begun
        /// Another import runs, here or in another copy, or that copy removes keys.
        case busy
        /// The folder or a lock file cannot be used, so nothing could be saved.
        case unavailable
    }

    /// After true, call ``endImport()``.
    public func beginImport() -> Bool { startImport() == .begun }

    /// After ``ImportStart/begun``, call ``endImport()``.
    public func startImport() -> ImportStart {
        guard (try? POSIXFile.ensureDirectory(paths.storeDirectory)) != nil else { return .unavailable }
        switch announce() {
        case .announced: break
        case .busy: return .busy
        case .unavailable: return .unavailable
        }
        return lock.withLock {
            guard importFile < 0 else { return .busy }
            let found = Self.openLock(paths.openVPNImportLockFile)
            guard found >= 0 else { return .unavailable }
            guard flock(found, LOCK_EX | LOCK_NB) == 0 else {
                let isTaken = errno == EWOULDBLOCK
                close(found)
                return isTaken ? .busy : .unavailable
            }
            importFile = found
            importHolders = 1
            return .begun
        }
    }

    public func endImport() {
        lock.withLock {
            guard importFile >= 0 else { return }
            importHolders -= 1
            guard importHolders == 0 else { return }
            Self.release(importFile)
            importFile = -1
        }
    }

    /// Runs `body`, which takes an OpenVPN profile away, while no other copy
    /// imports: that one would write the profile back, without its keys. This
    /// copy's own import notices a deletion by itself. Nil when it did not run.
    func whileNoOtherCopyImports<Value>(_ body: () throws -> Value) rethrows -> Value? {
        let isJoined = lock.withLock {
            guard importFile >= 0 else { return false }
            importHolders += 1
            return true
        }
        guard isJoined || beginImport() else { return nil }
        defer { endImport() }
        return try body()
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
        if file < 0 { file = Self.openLock(paths.openVPNLockFile) }
        guard file >= 0 else { return .unavailable }
        guard flock(file, kind | LOCK_NB) == 0 else { return errno == EWOULDBLOCK ? .busy : .unavailable }
        isHeld = true
        return .announced
    }

    /// A program that is being started has a copy of the descriptor for a moment,
    /// and the lock would stay with that copy after a mere `close`.
    private static func release(_ descriptor: Int32) {
        flock(descriptor, LOCK_UN)
        close(descriptor)
    }

    private static func openLock(_ url: URL) -> Int32 {
        url.withUnsafeFileSystemRepresentation { path in
            guard let path else { return -1 }
            return open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        }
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
