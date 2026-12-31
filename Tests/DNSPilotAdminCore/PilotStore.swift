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
    /// No typed approval of this profile that can still be reused.
    case notRemembered(ProfileID)
    /// This profile's connection, or the approval in place, holds something
    /// else than the typed approval kept for reuse.
    case differs(ProfileID)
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
    /// How long a typed approval may be reused without asking, from the
    /// moment it was typed. Reusing it never moves this.
    public static let earlierLifetimeSeconds: Int64 = 30 * 24 * 60 * 60
    /// The longest approval `renew` issues.
    public static let maximumRenewalSeconds: Int64 = 7 * 24 * 60 * 60
    /// The typed approvals kept for reuse, all in one file, so they end
    /// together with its removal.
    public static let earlierName = "earlier.jsonl"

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

    /// What a user decided about a profile in the app: the helper's own
    /// record, which this tool only reads.
    public enum AppDecision: Equatable, Sendable { case none, approved, takenBack, unreadable }

    public static func appDecision(rootPath: String, owner: uid_t, uid: UInt32, profileID: ProfileID) throws(PilotStoreFailure) -> AppDecision {
        guard let folder = try openDecisions(rootPath: rootPath, owner: owner) else { return .none }
        return folder.decision(uid: uid, profileID: profileID)
    }

    public static func appDecisions(rootPath: String, owner: uid_t, uid: UInt32) throws(PilotStoreFailure) -> [(ProfileID, AppDecision)] {
        guard let folder = try openDecisions(rootPath: rootPath, owner: owner) else { return [] }
        let prefix = "approval-\(uid)-", suffix = ".json"
        return try folder.names().compactMap { name in
            guard name.hasPrefix(prefix), name.hasSuffix(suffix), let profile = ProfileID(rawValue: String(name.dropFirst(prefix.count).dropLast(suffix.count))),
                  name == DNSApproval.fileName(uid: uid, profileID: profile) else { return nil }
            return (profile, folder.decision(uid: uid, profileID: profile))
        }
    }

    /// Nil when no user decided anything in the app yet.
    private static func openDecisions(rootPath: String, owner: uid_t) throws(PilotStoreFailure) -> PilotStore? {
        let folder = Darwin.open(rootPath + "/" + decisionsName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard folder >= 0 else {
            if errno == ENOENT { return nil }
            throw .refused(decisionsName)
        }
        guard isPrivate(folder, owner: owner) else {
            close(folder)
            throw .refused(decisionsName)
        }
        return PilotStore(directory: folder, owner: owner)
    }
    static let decisionsName = "dns-approvals"

    private func decision(uid: UInt32, profileID: ProfileID) -> AppDecision {
        let bytes: Data?
        do { bytes = try read(DNSApproval.fileName(uid: uid, profileID: profileID), limit: DNSApproval.maximumBytes) } catch { return .unreadable }
        guard let bytes else { return .none }
        guard let approval = DNSApproval.parse(bytes, uid: uid, profileID: profileID) else { return .unreadable }
        return approval.yeses.isEmpty ? .takenBack : .approved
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
    /// `remembering` keeps what was just reviewed for `renew`; an entry that
    /// was only carried over keeps the record it has.
    public func commit(_ grant: DNSPilotGrant, reviewed: [Reviewed], replacing standing: Data?, scope: PilotScope = .any,
                       remembering: Bool = false, now: Int64) throws(PilotStoreFailure) {
        try locked { () throws(PilotStoreFailure) in
            if scope != .any {
                let waiting = try proposalsLocked(uid: grant.uid), current = try grantLocked(now: now).grant
                if let refusal = scope.refusal(entries: grant.entries, waiting: waiting.map(\.proposal.subject), standing: current, uid: grant.uid) { throw refusal }
                guard waiting == reviewed else { throw .changed(waiting[0].name) }
            }
            guard remembering else { return try commitLocked(grant, reviewed: reviewed, replacing: standing, now: now) }
            // A refused approval must leave the records alone too.
            _ = try Self.validated(grant, now: now)
            try unchangedLocked(reviewed: reviewed, standing: standing)
            let typed = Set(reviewed.map(\.proposal.subject.profileID)), profiles = Set(grant.entries.map(\.profileID))
            // The records replaced go first, so a failure in between leaves
            // nothing to reuse instead of the settings replaced.
            let kept = try earlierLocked(uid: grant.uid, now: now).filter {
                let profile = $0.entries[0].profileID
                return profiles.contains(profile) && !typed.contains(profile)
            }
            try writeEarlierLocked(kept)
            try commitLocked(grant, reviewed: reviewed, replacing: standing, now: now)
            try writeEarlierLocked(kept + grant.entries.filter { typed.contains($0.profileID) }.map { entry throws(PilotStoreFailure) in
                try Self.record(entry, uid: grant.uid, typedAt: grant.issuedAt)
            })
        }
    }

    // MARK: Reusing a typed approval

    /// The record of one typed approval: a grant of its one entry, one line of
    /// a file the helper never reads, that ends 30 days after it was typed.
    private static func record(_ entry: DNSPilotSubject, uid: UInt32, typedAt: Int64) throws(PilotStoreFailure) -> DNSPilotGrant {
        guard let record = DNSPilotGrant(id: UUID(), uid: uid, issuedAt: typedAt, expiresAt: typedAt + earlierLifetimeSeconds, entries: [entry]) else {
            throw .readBack("the record of the approval does not validate")
        }
        return record
    }

    /// The records of `uid` that can still be reused. A line that ended, is
    /// another user's or does not validate counts for nothing.
    private func earlierLocked(uid: UInt32, now: Int64) throws(PilotStoreFailure) -> [DNSPilotGrant] {
        guard let bytes = try read(Self.earlierName, limit: DNSPilotGrant.maximumEntries * (DNSPilotGrant.maximumBytes + 1)) else { return [] }
        return bytes.split(separator: UInt8(ascii: "\n")).compactMap { line in
            guard let record = try? DNSPilotGrant.parse(Data(line), now: now), record.uid == uid, record.entries.count == 1 else { return nil }
            return record
        }
    }

    private func writeEarlierLocked(_ records: [DNSPilotGrant]) throws(PilotStoreFailure) {
        guard !records.isEmpty else {
            try remove(Self.earlierName)
            guard fsync(directory) == 0 else { throw .io("sync the pilot directory", errno) }
            return
        }
        var bytes = Data()
        for record in records {
            guard let line = try? record.encoded() else { throw .readBack("the record of the approval does not validate") }
            bytes += line + [UInt8(ascii: "\n")]
        }
        try placeLocked(bytes, as: Self.earlierName) { () throws(PilotStoreFailure) in }
    }

    /// The typed approvals of `uid` that can still be reused.
    public func earlier(uid: UInt32, now: Int64) throws(PilotStoreFailure) -> [DNSPilotGrant] {
        try locked { () throws(PilotStoreFailure) in try earlierLocked(uid: uid, now: now) }
    }

    /// Keeps the approval in place for reuse, from now. Only after the user
    /// typed yes to exactly `shown`, its bytes. The approval itself stays.
    public func keepStanding(_ shown: Data, uid: UInt32, now: Int64) throws(PilotStoreFailure) {
        try locked { () throws(PilotStoreFailure) in
            let standing = try grantLocked(now: now)
            guard standing.bytes == shown, case .valid(let grant) = standing.grant else { throw .changed(Self.grantName) }
            guard grant.uid == uid else { throw .otherUser }
            try writeEarlierLocked(grant.entries.map { entry throws(PilotStoreFailure) in try Self.record(entry, uid: uid, typedAt: now) })
        }
    }

    /// Issues, without asking, exactly the typed approvals of `profiles`, for
    /// at most `seconds` and never past the first of them to end. Everything
    /// is read and written under one lock. Refused when one of them is gone,
    /// ended or another user's, when a connection waits for something they do
    /// not hold, or when the approval in place holds any other profile or
    /// other settings for one of them.
    public func renew(_ profiles: [ProfileID], uid: UInt32, seconds: Int64, now: Int64) throws(PilotStoreFailure) -> DNSPilotGrant {
        try locked { () throws(PilotStoreFailure) in
            guard (1...Self.maximumRenewalSeconds).contains(seconds) else { throw .readBack("the approval is out of bounds") }
            let kept = try earlierLocked(uid: uid, now: now)
            var records: [DNSPilotGrant] = []
            for profile in profiles {
                guard let record = kept.first(where: { $0.entries[0].profileID == profile }) else { throw .notRemembered(profile) }
                records.append(record)
            }
            let entries = records.flatMap(\.entries), waiting = try proposalsLocked(uid: uid), standing = try grantLocked(now: now)
            for item in waiting {
                let wanted = item.proposal.subject
                guard entries.contains(where: { $0.covers(wanted) }) else { throw .differs(wanted.profileID) }
            }
            if case .valid(let current) = standing.grant {
                guard current.uid == uid else { throw .otherUser }
                for entry in current.entries {
                    guard profiles.contains(entry.profileID) else { throw .otherProfile }
                    guard entries.contains(entry) else { throw .differs(entry.profileID) }
                }
            }
            for (index, one) in entries.enumerated() {
                for other in entries[(index + 1)...] where one.allDomains.contains(where: { name in
                    other.allDomains.contains { DNSDomainOverlap.overlaps(name, $0) }
                }) { throw .competingNames }
            }
            guard let last = records.map(\.expiresAt).min(),
                  let grant = DNSPilotGrant(id: UUID(), uid: uid, issuedAt: now, expiresAt: min(now + seconds, last), entries: entries)
            else { throw .readBack("the approval is out of bounds") }
            try commitLocked(grant, reviewed: waiting, replacing: standing.bytes, now: now)
            return grant
        }
    }

    private func commitLocked(_ grant: DNSPilotGrant, reviewed: [Reviewed], replacing standing: Data?, now: Int64) throws(PilotStoreFailure) {
        let bytes = try Self.validated(grant, now: now)
        try placeLocked(bytes, as: Self.grantName) { () throws(PilotStoreFailure) in
            try self.unchangedLocked(reviewed: reviewed, standing: standing)
            self.beforeRename?()
        }
        for item in reviewed { try remove(item.name) }
    }

    private static func validated(_ grant: DNSPilotGrant, now: Int64) throws(PilotStoreFailure) -> Data {
        guard let bytes = try? grant.encoded(), (try? DNSPilotGrant.parse(bytes, now: now)) == grant else {
            throw .readBack("the approval does not validate")
        }
        return bytes
    }

    /// The requests and the approval in place are still the ones shown.
    private func unchangedLocked(reviewed: [Reviewed], standing: Data?) throws(PilotStoreFailure) {
        for item in reviewed {
            guard try read(item.name, limit: DNSPilotProposal.maximumBytes) == item.bytes else { throw .changed(item.name) }
        }
        guard try read(Self.grantName, limit: DNSPilotGrant.maximumBytes) == standing else { throw .changed(Self.grantName) }
    }

    /// Writes `bytes` as `name`, atomically, `check` last before the rename,
    /// and reads them back.
    private func placeLocked(_ bytes: Data, as name: String, check: () throws(PilotStoreFailure) -> Void) throws(PilotStoreFailure) {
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
            try check()
            guard renameat(directory, Self.temporaryName, directory, name) == 0 else { throw .io("put the approval in place", errno) }
        } catch {
            _ = unlinkat(directory, Self.temporaryName, 0)
            throw error
        }
        guard fsync(directory) == 0 else { throw .readBack("sync the pilot directory errno \(errno)") }
        guard try read(name, limit: bytes.count) == bytes else { throw .readBack("the approval in place is not the one written") }
    }

    /// Withdraws the approval; the helper notices at its next check. The
    /// typed approvals kept for reuse go first and all at once, unless told
    /// otherwise, so `renew` cannot undo an interrupted withdrawal.
    public func revoke(keepingEarlier: Bool = false) throws(PilotStoreFailure) {
        try locked { () throws(PilotStoreFailure) in
            if !keepingEarlier { try writeEarlierLocked([]) }
            try remove(Self.grantName)
            guard fsync(directory) == 0 else { throw .io("sync the pilot directory", errno) }
        }
    }

    private func remove(_ name: String) throws(PilotStoreFailure) {
        if unlinkat(directory, name, 0) != 0, errno != ENOENT { throw .io("remove \(name)", errno) }
    }
}
