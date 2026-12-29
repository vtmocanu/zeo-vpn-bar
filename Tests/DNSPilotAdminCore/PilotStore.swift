import Darwin
import FixtureDNSRecord
import Foundation
import VPNCore

public enum PilotStoreFailure: Error, Equatable, Sendable {
    /// The helper state directory, or the pilot directory in it, is missing
    /// or not a private directory of the expected owner.
    case root(String)
    case notArmed
    case directory(String)
    /// The helper or another run of this tool kept the directory locked.
    case busy
    /// The profiles waiting or approved are not the ones asked for.
    case otherProfile
    /// Two profiles meant to stand side by side want the same or nested names.
    case competingNames
    /// Limited to named profiles, but the valid approval is another user's.
    case otherUser
    /// A file is there but is not a private regular file of the owner.
    case refused(String)
    /// A reviewed file is gone or no longer the one shown.
    case changed(String)
    case io(String, Int32)
    case readBack(String)
}

/// Which profiles an approval may touch.
public enum PilotScope: Equatable, Sendable {
    case any
    /// Only this profile may be waiting. Alone, it must be the whole approval.
    /// `beside` a profile this user has already approved, the approval must
    /// hold exactly the two, with that one's entry as it stands and no name
    /// of one the same as, above or below a name of the other. `also` are
    /// exactly the names the user adds to what this profile asked for.
    case only(ProfileID, beside: ProfileID? = nil, also: [DNSDomain] = [])

    /// Why `entries` may not become the approval; nil when they may.
    func refusal(entries: [DNSPilotSubject], waiting: [DNSPilotSubject], standing: PilotStore.Grant, uid: UInt32) -> PilotStoreFailure? {
        guard case .only(let only, let beside, let also) = self else { return nil }
        var approved: DNSPilotGrant?
        if case .valid(let grant) = standing { approved = grant }
        if let approved, approved.uid != uid { return .otherUser }
        let wanted = [only] + (beside.map { [$0] } ?? [])
        guard entries.count == wanted.count, Set(entries.map(\.profileID)) == Set(wanted), waiting.map(\.profileID) == [only] else { return .otherProfile }
        // What is approved for it is what it asked for, with exactly the added names.
        guard let wantedEntry = waiting[0].adding(also), entries.contains(wantedEntry) else { return .changed(DNSPilotProposal.fileName(for: only.rawValue)) }
        guard let beside else { return nil }
        guard let approved, approved.entries.allSatisfy({ wanted.contains($0.profileID) }),
              let kept = approved.entries.first(where: { $0.profileID == beside }), entries.contains(kept) else { return .otherProfile }
        guard !wantedEntry.allDomains.contains(where: { name in kept.allDomains.contains { DNSDomainOverlap.overlaps(name, $0) } }) else { return .competingNames }
        return nil
    }
}

/// The DNS pilot directory from the administrator's side: the only code that
/// creates it or writes and removes the grant. The helper reads the grant and
/// writes the proposals. Both sides take the directory's lock for their file
/// steps; it is never held while the user is reading.
public final class PilotStore {
    public static let directoryName = "dns-pilot"
    public static let grantName = "grant.json"
    static let temporaryName = "grant.json.new"
    static let fileMode: mode_t = 0o600

    public struct Reviewed: Equatable, Sendable {
        public let name: String
        public let bytes: Data
        public let proposal: DNSPilotProposal
    }

    /// Test seam: runs under the lock, after the reviewed files matched and
    /// before the approval is put in place.
    var beforeRename: (() -> Void)?

    private let directory: Int32
    private let owner: uid_t

    private init(directory: Int32, owner: uid_t) { self.directory = directory; self.owner = owner }
    deinit { close(directory) }

    /// Opens the pilot directory in the helper state directory at `rootPath`,
    /// creating it only when `create` is set.
    public static func open(rootPath: String, owner: uid_t, create: Bool = false) throws(PilotStoreFailure) -> PilotStore {
        let root = Darwin.open(rootPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw .root("open errno \(errno)") }
        defer { close(root) }
        guard isPrivate(root, owner: owner) else { throw .root("not a private directory of uid \(owner)") }
        if create {
            if mkdirat(root, directoryName, 0o700) != 0, errno != EEXIST { throw .io("create the pilot directory", errno) }
            guard fsync(root) == 0 else { throw .io("sync the state directory", errno) }
        }
        let directory = openat(root, directoryName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else {
            if errno == ENOENT { throw .notArmed }
            throw .directory("open errno \(errno)")
        }
        guard isPrivate(directory, owner: owner) else {
            close(directory)
            throw .directory("not a private directory of uid \(owner)")
        }
        return PilotStore(directory: directory, owner: owner)
    }

    /// Runs `body` under the directory's lock. The helper holds it only for
    /// one small write, so waiting is bounded at two seconds.
    private func locked<T>(_ body: () throws(PilotStoreFailure) -> T) throws(PilotStoreFailure) -> T {
        var tries = 0
        while flock(directory, LOCK_EX | LOCK_NB) != 0 {
            guard errno == EWOULDBLOCK || errno == EINTR else { throw .io("lock the pilot directory", errno) }
            tries += 1
            guard tries < 100 else { throw .busy }
            usleep(20_000)
        }
        defer { flock(directory, LOCK_UN) }
        return try body()
    }

    private static func isPrivate(_ fd: Int32, owner: uid_t) -> Bool {
        var info = stat()
        return fstat(fd, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR && info.st_uid == owner && info.st_mode & 0o077 == 0
    }

    /// Nil only for a missing file. The same checks as the helper's reader.
    func read(_ name: String, limit: Int) throws(PilotStoreFailure) -> Data? {
        let fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw .refused(name)
        }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == owner,
              info.st_mode & 0o7777 == Self.fileMode, info.st_nlink == 1 else { throw .refused(name) }
        var collected = Data(), chunk = [UInt8](repeating: 0, count: limit + 1)
        while collected.count <= limit {
            let wanted = limit + 1 - collected.count
            let count = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, wanted) }
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw .io("read \(name)", errno) }
            if count == 0 { return collected }
            collected.append(contentsOf: chunk[0..<count])
        }
        throw .refused(name)
    }

    private func names() throws(PilotStoreFailure) -> [String] {
        let copy = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard copy >= 0 else { throw .io("list the pilot directory", errno) }
        guard let stream = fdopendir(copy) else { close(copy); throw .io("list the pilot directory", errno) }
        defer { closedir(stream) }
        var found: [String] = []
        while let entry = readdir(stream) {
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(cString: $0) }
            }
            if name != ".", name != ".." { found.append(name) }
        }
        return found.sorted()
    }

    /// The proposals `uid`'s own connections left, each exactly as stored.
    /// A file that is not a valid proposal under its own name is refused.
    public func proposals(uid: UInt32) throws(PilotStoreFailure) -> [Reviewed] {
        try locked { () throws(PilotStoreFailure) in try proposalsLocked(uid: uid) }
    }

    private func proposalsLocked(uid: UInt32) throws(PilotStoreFailure) -> [Reviewed] {
        var result: [Reviewed] = []
        for name in try names() where name.hasPrefix("proposal-") && name.hasSuffix(".json") {
            guard let bytes = try read(name, limit: DNSPilotProposal.maximumBytes) else { continue }
            guard let proposal = DNSPilotProposal.parse(bytes),
                  DNSPilotProposal.fileName(for: proposal.subject.profileID.rawValue) == name else { throw .refused(name) }
            if proposal.uid == uid { result.append(Reviewed(name: name, bytes: bytes, proposal: proposal)) }
        }
        return result
    }

    public enum Grant: Equatable, Sendable {
        case none
        case valid(DNSPilotGrant)
        case invalid(DNSPilotGrant.Refusal)
    }

    /// The grant as it stands, and its bytes for `commit` to compare.
    public func grant(now: Int64) throws(PilotStoreFailure) -> (grant: Grant, bytes: Data?) {
        try locked { () throws(PilotStoreFailure) in try grantLocked(now: now) }
    }

    private func grantLocked(now: Int64) throws(PilotStoreFailure) -> (grant: Grant, bytes: Data?) {
        guard let bytes = try read(Self.grantName, limit: DNSPilotGrant.maximumBytes) else { return (.none, nil) }
        do { return (.valid(try DNSPilotGrant.parse(bytes, now: now)), bytes) } catch { return (.invalid(error), bytes) }
    }

    /// Writes `grant` in place of any earlier one, atomically, only while
    /// every reviewed proposal, and the approval it replaces, is still byte
    /// for byte the one shown; then reads it back and removes those
    /// proposals. One lock covers all of it, so the helper cannot replace a
    /// proposal between its check and the rename or its removal. `scope` is
    /// checked again here, against what is waiting and standing now.
    public func commit(_ grant: DNSPilotGrant, reviewed: [Reviewed], replacing standing: Data?, scope: PilotScope = .any,
                       now: Int64) throws(PilotStoreFailure) {
        try locked { () throws(PilotStoreFailure) in
            if scope != .any {
                let waiting = try proposalsLocked(uid: grant.uid), current = try grantLocked(now: now).grant
                if let refusal = scope.refusal(entries: grant.entries, waiting: waiting.map(\.proposal.subject), standing: current, uid: grant.uid) { throw refusal }
                guard waiting == reviewed else { throw .changed(waiting[0].name) }
            }
            try commitLocked(grant, reviewed: reviewed, replacing: standing, now: now)
        }
    }

    private func commitLocked(_ grant: DNSPilotGrant, reviewed: [Reviewed], replacing standing: Data?, now: Int64) throws(PilotStoreFailure) {
        guard let bytes = try? grant.encoded(), (try? DNSPilotGrant.parse(bytes, now: now)) == grant else {
            throw .readBack("the approval does not validate")
        }
        try remove(Self.temporaryName)
        let fd = openat(directory, Self.temporaryName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, Self.fileMode)
        guard fd >= 0 else { throw .io("create the temporary file", errno) }
        do throws(PilotStoreFailure) {
            defer { close(fd) }
            guard fchmod(fd, Self.fileMode) == 0 else { throw .io("mode the temporary file", errno) }
            var offset = 0
            while offset < bytes.count {
                let wrote = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
                if wrote < 0, errno == EINTR { continue }
                guard wrote > 0 else { throw .io("write the temporary file", errno) }
                offset += wrote
            }
            guard fsync(fd) == 0 else { throw .io("sync the temporary file", errno) }
            for item in reviewed {
                guard try read(item.name, limit: DNSPilotProposal.maximumBytes) == item.bytes else { throw .changed(item.name) }
            }
            guard try read(Self.grantName, limit: DNSPilotGrant.maximumBytes) == standing else { throw .changed(Self.grantName) }
            beforeRename?()
            guard renameat(directory, Self.temporaryName, directory, Self.grantName) == 0 else { throw .io("put the approval in place", errno) }
        } catch {
            _ = unlinkat(directory, Self.temporaryName, 0)
            throw error
        }
        guard fsync(directory) == 0 else { throw .readBack("sync the pilot directory errno \(errno)") }
        guard try grantLocked(now: now).grant == .valid(grant) else { throw .readBack("the approval in place is not the one written") }
        for item in reviewed { try remove(item.name) }
    }

    /// Withdraws the approval; the helper notices at its next check.
    public func revoke() throws(PilotStoreFailure) {
        try locked { () throws(PilotStoreFailure) in
            try remove(Self.grantName)
            guard fsync(directory) == 0 else { throw .io("sync the pilot directory", errno) }
        }
    }

    private func remove(_ name: String) throws(PilotStoreFailure) {
        if unlinkat(directory, name, 0) != 0, errno != ENOENT { throw .io("remove \(name)", errno) }
    }
}
