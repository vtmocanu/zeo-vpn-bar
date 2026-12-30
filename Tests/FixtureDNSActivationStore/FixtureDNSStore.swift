import Darwin
import FixtureDNSRecord
import Foundation

/// What the broker knows about a record's owner process. Only `dead` is
/// proof: an owner the broker cannot see is never presumed gone.
public enum FixtureOwnerState: Equatable, Sendable {
    case alive
    /// No such process (ESRCH, which Darwin also reports for a zombie), a
    /// zombie status, or another process at that PID (a different start time).
    case dead
    case unknown
}

public protocol FixtureOwnerProbing: Sendable {
    func state(of owner: FixtureDNSActivation.Owner) -> FixtureOwnerState
}

/// The kernel's view of a record owner, three-valued.
public struct ProcessFixtureOwnerProbe: FixtureOwnerProbing {
    /// The broker writes records as root.
    public static let production = ProcessFixtureOwnerProbe(expectedUID: 0)

    let expectedUID: uid_t

    public init(expectedUID: uid_t) {
        self.expectedUID = expectedUID
    }

    public func state(of owner: FixtureDNSActivation.Owner) -> FixtureOwnerState {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        errno = 0
        let got = proc_pidinfo(owner.pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard got == size else { return got <= 0 && errno == ESRCH ? .dead : .unknown }
        guard info.pbi_pid == UInt32(owner.pid) else { return .unknown }
        if info.pbi_start_tvsec != UInt64(owner.startSeconds) || info.pbi_start_tvusec != UInt64(owner.startMicroseconds) {
            return .dead
        }
        if info.pbi_status == UInt32(SZOMB) { return .dead }
        // The recorded process, still there: exiting or under another user
        // proves nothing yet.
        guard info.pbi_uid == expectedUID, info.pbi_flags & UInt32(PROC_FLAG_INEXIT) == 0 else { return .unknown }
        return .alive
    }
}

/// One record entry as the broker writes it; the shared decoder validates
/// what was written when it is read back.
public struct FixtureDNSEntryInput: Equatable, Sendable {
    public var profileID: String
    public var host: String
    public var port: Int
    public var serverPin: String
    public var servers: [String]
    public var domains: [String]
    public var unusedPartners: [String]

    public init(profileID: String, host: String, port: Int, serverPin: String, servers: [String], domains: [String],
                unusedPartners: [String]) {
        self.profileID = profileID
        self.host = host
        self.port = port
        self.serverPin = serverPin
        self.servers = servers
        self.domains = domains
        self.unusedPartners = unusedPartners
    }
}

/// Why the record file could not be read as bytes. The helper's lease store
/// applies the same checks to the same file.
public enum FixtureRecordRefusal: Equatable, Sendable {
    case wrongType
    case wrongOwner
    case wrongMode
    case linked
    case tooLarge
    case io(Int32)
}

/// The device and inode of a file the broker wrote.
public struct FixtureFileIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t
}

public enum FixtureRecordFile: Equatable, Sendable {
    case absent
    case bytes(Data, FixtureFileIdentity)
    case refused(FixtureRecordRefusal)
}

public enum FixtureDNSStoreFailure: Error, Equatable, Sendable {
    /// The helper state directory is missing or not a private root directory.
    case root(String)
    /// The fixture directory is the wrong type, owner or mode.
    case directory(FixtureRecordRefusal)
    /// Another session holds the fixture directory's lock.
    case busy
    case io(String, Int32)
    /// A record from before this session that cannot be proven stale. It is
    /// kept, and the case does not run.
    case leftover(String)
    /// The record this session wrote did not read back as written. It stays
    /// owned (and withdrawn at the end) when the rename happened.
    case readBack(String)
    /// The file in place is not the one this session wrote; it is kept.
    case notOwned(String)
    case invalidRequest(String)
    /// The caller called off the write right before the rename: nothing
    /// was published.
    case abandoned(String)
}

/// The fixture DNS activation record, from the broker's side (PRD #4 M3
/// D2c-3): the one place that creates, writes and removes it. Holds an
/// exclusive lock on the fixture directory for its lifetime, so two sessions
/// never share a record. Removes a file only with proof: a leftover once it
/// validates in full and is expired or its owner is dead, and its own record
/// only while the file in place is the exact one it wrote.
public final class FixtureDNSStore: @unchecked Sendable {
    public static let directoryName = "fixture-dns"
    public static let recordName = "activation.json"
    static let temporaryName = "activation.json.new"
    static let fileMode: mode_t = 0o600

    /// Test seams. Production leaves them nil.
    struct Hooks {
        /// After the rename put the record in place, before the directory
        /// sync and the read-back.
        var afterRename: (() throws -> Void)?
        /// Replaces `fsync` of the fixture directory; returns its result.
        var syncDirectory: ((Int32) -> Int32)?
    }

    private let lock = NSLock()
    private let directory: Int32
    private let expectedOwner: uid_t
    // Guarded by `lock`.
    private var released = false
    /// What this session wrote, kept from the moment the rename succeeded.
    private var written: (identity: FixtureFileIdentity, bytes: Data)?
    var hooks = Hooks()
    /// The directory's descriptor number, so a test can reuse it after
    /// `release()`.
    var descriptorNumber: Int32 { directory }

    private init(directory: Int32, expectedOwner: uid_t) {
        self.directory = directory
        self.expectedOwner = expectedOwner
    }

    deinit { release() }

    /// Opens the helper state directory at `rootPath` (a private directory
    /// of `expectedOwner`), opens or creates the fixture directory in it and
    /// takes its lock.
    public static func acquire(rootPath: String, expectedOwner: uid_t) throws(FixtureDNSStoreFailure) -> FixtureDNSStore {
        let root = open(rootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw .root("open errno \(errno)") }
        defer { close(root) }
        var info = stat()
        guard fstat(root, &info) == 0 else { throw .root("stat errno \(errno)") }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == expectedOwner, info.st_mode & 0o077 == 0 else {
            throw .root("not a private directory of uid \(expectedOwner)")
        }
        if mkdirat(root, directoryName, 0o700) != 0 && errno != EEXIST { throw .io("create the fixture directory", errno) }
        let directory = openat(root, directoryName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else {
            let code = errno
            throw code == ENOTDIR || code == ELOOP ? .directory(.wrongType) : .io("open the fixture directory", code)
        }
        var opened: Int32? = directory
        defer { if let opened { close(opened) } }
        guard fstat(directory, &info) == 0 else { throw .io("stat the fixture directory", errno) }
        guard info.st_mode & S_IFMT == S_IFDIR else { throw .directory(.wrongType) }
        guard info.st_uid == expectedOwner else { throw .directory(.wrongOwner) }
        guard info.st_mode & 0o077 == 0 else { throw .directory(.wrongMode) }
        guard flock(directory, LOCK_EX | LOCK_NB) == 0 else {
            throw errno == EWOULDBLOCK ? .busy : .io("lock the fixture directory", errno)
        }
        opened = nil
        return FixtureDNSStore(directory: directory, expectedOwner: expectedOwner)
    }

    /// Closes the directory, which drops the lock. Idempotent.
    public func release() {
        lock.withLock {
            guard !released else { return }
            released = true
            close(directory)
        }
    }

    /// Whether this session holds a record it wrote (and so must withdraw).
    public var holdsRecord: Bool { lock.withLock { written != nil } }

    // MARK: Reading

    /// The record file's bytes, with the helper's checks: a regular `0600`
    /// file of the expected owner with one link, read to at most one byte
    /// past the bound. Only a missing file is absent. After `release()` the
    /// directory is closed, and the read is refused with `EBADF` rather than
    /// touching a descriptor number that may since name another file.
    public func read() -> FixtureRecordFile {
        lock.withLock { released ? .refused(.io(EBADF)) : readLocked() }
    }

    private func readLocked() -> FixtureRecordFile {
        let fd = openat(directory, Self.recordName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            switch errno {
            case ENOENT: return .absent
            case ELOOP: return .refused(.wrongType)
            case let code: return .refused(.io(code))
            }
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { return .refused(.io(errno)) }
        guard info.st_mode & S_IFMT == S_IFREG else { return .refused(.wrongType) }
        guard info.st_uid == expectedOwner else { return .refused(.wrongOwner) }
        guard info.st_mode & 0o7777 == Self.fileMode else { return .refused(.wrongMode) }
        guard info.st_nlink == 1 else { return .refused(.linked) }
        let limit = FixtureDNSActivation.maximumBytes
        var collected = Data()
        var chunk = [UInt8](repeating: 0, count: limit + 1)
        while true {
            let wanted = limit + 1 - collected.count
            let count = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, wanted) }
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return .refused(.io(errno)) }
            if count == 0 { break }
            collected.append(contentsOf: chunk[0..<count])
            if collected.count > limit { return .refused(.tooLarge) }
        }
        return .bytes(collected, FixtureFileIdentity(device: info.st_dev, inode: info.st_ino))
    }

    // MARK: Sweeping

    public enum SweepOutcome: Equatable, Sendable {
        case clean
        /// A leftover was removed: `expired` or `ownerDead`.
        case removed(String)
    }

    /// Before activation: removes a leftover record only on proof. It must
    /// validate in full (entries included) and be expired by `now`, or name
    /// an owner the probe finds dead. Anything else is kept and refused.
    public func sweep(now: Int64, probe: any FixtureOwnerProbing) throws(FixtureDNSStoreFailure) -> SweepOutcome {
        lock.lock()
        defer { lock.unlock() }
        guard !released else { throw .invalidRequest("released") }
        guard written == nil else { throw .invalidRequest("this session already wrote a record") }
        switch readLocked() {
        case .absent:
            return .clean
        case .refused(let refusal):
            throw .leftover("unreadable: \(refusal)")
        case .bytes(let bytes, let identity):
            let record: FixtureDNSActivation
            do { record = try FixtureDNSActivation.parseIgnoringClock(bytes) } catch {
                throw .leftover("invalid: \(error)")
            }
            let reason: String
            if record.expiresAt <= now {
                reason = "expired"
            } else {
                switch probe.state(of: record.owner) {
                case .dead: reason = "ownerDead"
                case .alive: throw .leftover("its owner is alive")
                case .unknown: throw .leftover("its owner cannot be inspected")
                }
            }
            // The probe can take time: remove only the exact file judged.
            try unlinkLocked(ifStill: identity, bytes: bytes)
            guard syncDirectoryLocked() == 0 else { throw .io("sync the fixture directory", errno) }
            return .removed(reason)
        }
    }

    // MARK: Writing

    /// Writes the record for `owner`, expiring after `window` (at most the
    /// record's two-hour bound), and reads it back. From the moment the
    /// rename succeeds the record is this session's to withdraw, even when
    /// the sync or the read-back then fails.
    ///
    /// `beforeRename` runs once the temporary file is written and synced,
    /// right before the rename publishes it; a reason it returns calls the
    /// write off (`abandoned`), and the temporary file is removed.
    public func activate(entries: [FixtureDNSEntryInput], owner: FixtureDNSActivation.Owner, window: Duration,
                         now: Int64, beforeRename: (() -> String?)? = nil) throws(FixtureDNSStoreFailure) {
        lock.lock()
        defer { lock.unlock() }
        guard !released else { throw .invalidRequest("released") }
        guard written == nil else { throw .invalidRequest("this session already wrote a record") }
        let seconds = window.components.seconds
        guard seconds > 0 else { throw .invalidRequest("no window left") }
        let expiresAt = now + min(seconds, FixtureDNSActivation.maximumLifetimeSeconds)
        let bytes = try Self.encode(entries: entries, owner: owner, expiresAt: expiresAt)
        guard bytes.count <= FixtureDNSActivation.maximumBytes else { throw .invalidRequest("record too large") }
        // Validated before anything is written, so an invalid request never
        // leaves a record the helper would refuse.
        let encoded: FixtureDNSActivation
        do { encoded = try FixtureDNSActivation.parse(bytes, now: now) } catch { throw .invalidRequest("does not validate: \(error)") }
        guard encoded.owner == owner, encoded.expiresAt == expiresAt, encoded.entries.count == entries.count else {
            throw .invalidRequest("encodes to a different record")
        }
        // A temporary file left by a session that died mid-write is never read
        // by the helper; only the lock holder writes it.
        if unlinkat(directory, Self.temporaryName, 0) != 0 && errno != ENOENT { throw .io("remove the temporary file", errno) }
        let fd = openat(directory, Self.temporaryName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, Self.fileMode)
        guard fd >= 0 else { throw .io("create the temporary file", errno) }
        var info = stat()
        do throws(FixtureDNSStoreFailure) {
            defer { close(fd) }
            guard fchmod(fd, Self.fileMode) == 0 else { throw .io("mode the temporary file", errno) }
            try Self.writeAll(fd, bytes)
            guard fsync(fd) == 0 else { throw .io("sync the temporary file", errno) }
            guard fstat(fd, &info) == 0 else { throw .io("stat the temporary file", errno) }
        } catch {
            _ = unlinkat(directory, Self.temporaryName, 0)
            throw error
        }
        if let reason = beforeRename?() {
            _ = unlinkat(directory, Self.temporaryName, 0)
            throw .abandoned(reason)
        }
        let identity = FixtureFileIdentity(device: info.st_dev, inode: info.st_ino)
        // Never replaces a record: the sweep left none, and anything that
        // appeared since is not this session's.
        guard renameatx_np(directory, Self.temporaryName, directory, Self.recordName, UInt32(RENAME_EXCL)) == 0 else {
            let code = errno
            _ = unlinkat(directory, Self.temporaryName, 0)
            throw code == EEXIST ? .notOwned("a record appeared before the rename") : .io("rename the record", code)
        }
        written = (identity, bytes)
        do { try hooks.afterRename?() } catch { throw .readBack("after the rename: \(error)") }
        guard syncDirectoryLocked() == 0 else { throw .readBack("sync the fixture directory errno \(errno)") }
        switch readLocked() {
        case .bytes(let read, let readIdentity):
            guard readIdentity == identity, read == bytes else { throw .readBack("the file in place is not the one written") }
            let record: FixtureDNSActivation
            do { record = try FixtureDNSActivation.parse(read, now: now) } catch { throw .readBack("does not decode: \(error)") }
            guard record.owner == owner, record.expiresAt == expiresAt, record.entries.count == entries.count else {
                throw .readBack("decodes to a different record")
            }
        case .absent:
            throw .readBack("missing after the rename")
        case .refused(let refusal):
            throw .readBack("refused after the rename: \(refusal)")
        }
    }

    /// Removes the record this session wrote, only while the file in place
    /// is that exact file (device, inode and bytes, so the run ID too); any
    /// other file is kept. The record stays this session's until the
    /// directory sync succeeded and the name reads absent, so a failed sync
    /// is retried by the next call even when the file is already gone.
    public func withdraw() throws(FixtureDNSStoreFailure) {
        lock.lock()
        defer { lock.unlock() }
        guard let written else { return }
        guard !released else { throw .invalidRequest("released") }
        switch readLocked() {
        case .absent:
            break
        case .refused(let refusal):
            throw .notOwned("the record in place is refused: \(refusal)")
        case .bytes(let bytes, let identity):
            guard identity == written.identity, bytes == written.bytes else { throw .notOwned("the record was replaced") }
            try unlinkLocked(ifStill: identity, bytes: bytes)
        }
        guard syncDirectoryLocked() == 0 else { throw .io("sync the fixture directory", errno) }
        guard case .absent = readLocked() else { throw .notOwned("a record is in place after the withdrawal") }
        self.written = nil
    }

    // MARK: Plumbing

    /// Unlinks the record after a last check that the file in place is the
    /// same file with the same bytes (an in-place edit keeps the inode). The
    /// caller syncs the directory. Only the lock holder writes here.
    private func unlinkLocked(ifStill identity: FixtureFileIdentity, bytes: Data) throws(FixtureDNSStoreFailure) {
        guard case .bytes(let current, let currentIdentity) = readLocked(), currentIdentity == identity, current == bytes else {
            throw .notOwned("the record changed before removal")
        }
        guard unlinkat(directory, Self.recordName, 0) == 0 else { throw .io("remove the record", errno) }
    }

    private func syncDirectoryLocked() -> Int32 {
        if let sync = hooks.syncDirectory { return sync(directory) }
        return fsync(directory)
    }

    private static func writeAll(_ fd: Int32, _ bytes: Data) throws(FixtureDNSStoreFailure) {
        var offset = 0
        while offset < bytes.count {
            let wrote = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            guard wrote > 0 else { throw .io("write the temporary file", wrote < 0 ? errno : EIO) }
            offset += wrote
        }
    }

    static func encode(entries: [FixtureDNSEntryInput], owner: FixtureDNSActivation.Owner,
                       expiresAt: Int64) throws(FixtureDNSStoreFailure) -> Data {
        let document: [String: Any] = [
            "version": 2,
            "expiresAt": expiresAt,
            "owner": [
                "runID": owner.runID.uuidString.lowercased(), "pid": Int(owner.pid),
                "startSeconds": owner.startSeconds, "startMicroseconds": Int(owner.startMicroseconds),
            ],
            "entries": entries.map { entry -> [String: Any] in
                [
                    "profileID": entry.profileID, "endpoint": ["host": entry.host, "port": entry.port],
                    "serverPin": entry.serverPin, "servers": entry.servers, "domains": entry.domains,
                    "unusedPartners": entry.unusedPartners,
                ]
            },
        ]
        do {
            return try JSONSerialization.data(withJSONObject: document, options: [.sortedKeys, .withoutEscapingSlashes])
        } catch {
            throw .invalidRequest("record does not encode")
        }
    }
}

extension FixtureDNSActivation.Owner {
    /// This process, with its kernel start time and a fresh run ID: the
    /// broker's owner, and the privileged lane's (M3 D3c).
    public static func currentProcess(runID: UUID) -> FixtureDNSActivation.Owner? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return FixtureDNSActivation.Owner(runID: runID, pid: getpid(), startSeconds: Int64(info.pbi_start_tvsec),
                                          startMicroseconds: Int32(info.pbi_start_tvusec))
    }
}
