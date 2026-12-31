import Darwin
@testable import FixtureDNSActivationStore
import FixtureDNSRecord
import FixtureRecordFileCases
import Foundation
import TestFolders
import Testing
@testable import SessionBrokerRuntime

// PRD #4 M3 D2c-3: the broker's side of the fixture DNS activation record.
// Unprivileged: a private temporary root stands in for the helper state
// directory, and the expected owner is the test user. Synthetic
// documentation values only.

private let now: Int64 = 1_800_000_000

private struct Root {
    let path: String

    init() throws {
        var template = Array((TestFolders.run.path + "/fixture-store-XXXXXX").utf8CString)
        guard let made = mkdtemp(&template) else { throw RootFailure() }
        path = String(cString: made)
        #expect(chmod(path, 0o700) == 0)
    }

    var directory: String { path + "/" + FixtureDNSStore.directoryName }
    var record: String { directory + "/" + FixtureDNSStore.recordName }

    func remove() {
        _ = chmod(directory, 0o700)
        try? FileManager.default.removeItem(atPath: path)
        try? FileManager.default.removeItem(atPath: directory + "-real")
    }

    func acquire() throws(FixtureDNSStoreFailure) -> FixtureDNSStore {
        try FixtureDNSStore.acquire(rootPath: path, expectedOwner: getuid())
    }

    /// Acquires after another store released. A suite running in parallel
    /// may fork between the release and this call: its child shares the
    /// released descriptor's lock until its exec closes the descriptor, so
    /// `busy` is retried for a bounded time.
    func acquireAfterRelease() throws(FixtureDNSStoreFailure) -> FixtureDNSStore {
        let limit = ContinuousClock.now + .seconds(5)
        while true {
            do { return try acquire() } catch .busy where ContinuousClock.now < limit { usleep(5_000) }
        }
    }

    func contents() -> Data? { FileManager.default.contents(atPath: record) }
}

private struct RootFailure: Error {}

private struct StubProbe: FixtureOwnerProbing {
    let answer: FixtureOwnerState
    func state(of owner: FixtureDNSActivation.Owner) -> FixtureOwnerState { answer }
}

/// A probe that acts (edits the record) before it answers.
private struct ActingProbe: FixtureOwnerProbing {
    let act: @Sendable () -> FixtureOwnerState
    func state(of owner: FixtureDNSActivation.Owner) -> FixtureOwnerState { act() }
}

private final class SyncCalls: @unchecked Sendable {
    var count = 0
    var failNext = 0
}

private let entry = FixtureDNSEntryInput(
    profileID: "6f9619ff-8b86-4011-b42d-00c04fc964ff", host: "gateway-a.test", port: 8443,
    serverPin: "pin-sha256:\(String(repeating: "A", count: 43))=", servers: ["192.0.2.53"], domains: ["corp.test"],
    unusedPartners: ["192.0.2.52"]
)

private let owner = FixtureDNSActivation.Owner(runID: UUID(uuidString: "0000feed-0000-4000-8000-0000000000d2")!, pid: 4242,
                                               startSeconds: 1_700_000_000, startMicroseconds: 7)

/// A record as another session would have left it.
private func leftover(_ root: Root, expiresAt: Int64, entries: [FixtureDNSEntryInput] = [entry]) throws {
    let bytes = try FixtureDNSStore.encode(entries: entries, owner: owner, expiresAt: expiresAt)
    if mkdir(root.directory, 0o700) != 0 { #expect(errno == EEXIST) }
    #expect(FileManager.default.createFile(atPath: root.record, contents: bytes) && chmod(root.record, 0o600) == 0)
}

private func inode(_ path: String) -> ino_t? {
    var info = stat()
    return lstat(path, &info) == 0 ? info.st_ino : nil
}

@Suite("Fixture DNS: the broker's record store", .serialized)
struct FixtureDNSStoreTests {
    /// The same table runs against the helper's reader (FixtureActivationReadTests).
    @Test("the shared file layouts read as the helper's reader reads them", arguments: FixtureRecordFileCase.allCases)
    func sharedLayouts(_ layout: FixtureRecordFileCase) throws {
        let root = try Root()
        defer { root.remove() }
        try layout.lay(at: root.directory)
        let outcome: FixtureRecordFileCase.Outcome?
        do {
            let store = try root.acquire()
            switch store.read() {
            case .absent: outcome = .absent
            case .bytes: outcome = .bytes
            case .refused(.wrongType): outcome = .wrongType
            case .refused(.wrongMode): outcome = .wrongMode
            case .refused(.linked): outcome = .linked
            case .refused(.tooLarge): outcome = .tooLarge
            case .refused: outcome = nil
            }
        } catch .directory(.wrongType) {
            outcome = .wrongType
        } catch .directory(.wrongMode) {
            outcome = .wrongMode
        } catch {
            outcome = nil
        }
        #expect(outcome == layout.expected)
    }

    @Test("the state directory must be an existing private directory of the expected owner")
    func rootChecks() throws {
        let root = try Root()
        defer { root.remove() }
        #expect(throws: FixtureDNSStoreFailure.self) { try FixtureDNSStore.acquire(rootPath: root.path + "/absent", expectedOwner: getuid()) }
        #expect(throws: FixtureDNSStoreFailure.self) { try FixtureDNSStore.acquire(rootPath: root.path, expectedOwner: getuid() + 1) }
        #expect(chmod(root.path, 0o750) == 0)
        #expect(throws: FixtureDNSStoreFailure.self) { try root.acquire() }
        #expect(chmod(root.path, 0o700) == 0)
        _ = try root.acquire()
        var info = stat()
        #expect(stat(root.directory, &info) == 0 && info.st_mode & 0o7777 == 0o700)
    }

    @Test("a second session cannot take the fixture directory until the first releases it")
    func exclusiveLock() throws {
        let root = try Root()
        defer { root.remove() }
        let first = try root.acquire()
        #expect(throws: FixtureDNSStoreFailure.busy) { try root.acquire() }
        first.release()
        first.release()
        _ = try root.acquireAfterRelease()
    }

    @Test("a written record reads back through the shared decoder, and withdrawal removes it")
    func writeReadBackWithdraw() throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        #expect(try store.sweep(now: now, probe: StubProbe(answer: .alive)) == .clean)
        try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
        #expect(store.holdsRecord)
        let record = try FixtureDNSActivation.parse(try #require(root.contents()), now: now)
        #expect(record.owner == owner && record.expiresAt == now + 600 && record.entries.count == 1)
        #expect(record.authorizing(profileID: record.entries[0].profileID, endpoint: record.entries[0].endpoint,
                                   matchedPin: record.entries[0].serverPin, servers: record.entries[0].servers,
                                   domains: record.entries[0].domains, now: now) != nil)
        var info = stat()
        #expect(lstat(root.record, &info) == 0 && info.st_mode & 0o7777 == 0o600 && info.st_nlink == 1)
        #expect(lstat(root.directory + "/" + FixtureDNSStore.temporaryName, &info) != 0)
        #expect(throws: FixtureDNSStoreFailure.self) { try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now) }
        try store.withdraw()
        #expect(!store.holdsRecord && root.contents() == nil)
        try store.withdraw()
    }

    @Test("after release the store touches no descriptor and keeps its claim on the record")
    func afterRelease() throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
        let number = store.descriptorNumber
        store.release()
        store.release()
        // Reuse the closed number for the same directory: reading through it
        // would find the record again. Bounded; another thread may take the
        // number first, and then the read below still must not succeed.
        var opened: [Int32] = []
        defer { opened.forEach { close($0) } }
        while opened.count < 256, !opened.contains(number) {
            let descriptor = open(root.directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            guard descriptor >= 0 else { break }
            opened.append(descriptor)
        }
        #expect(store.read() == .refused(.io(EBADF)))
        #expect(throws: FixtureDNSStoreFailure.invalidRequest("released")) { try store.withdraw() }
        #expect(throws: FixtureDNSStoreFailure.invalidRequest("released")) {
            try store.sweep(now: now, probe: StubProbe(answer: .dead))
        }
        #expect(store.holdsRecord && root.contents() != nil)
        // The lock went with the descriptor: a new session can take over.
        let next = try root.acquireAfterRelease()
        next.release()
    }

    @Test("the expiry is the remaining window, capped at the record's two-hour bound", arguments: [
        (Duration.seconds(600), Int64(600)), (.seconds(7200), 7200), (.seconds(3 * 3600), 7200), (.milliseconds(1500), 1),
    ])
    func expiryCap(window: Duration, lifetime: Int64) throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        try store.activate(entries: [entry], owner: owner, window: window, now: now)
        #expect(try FixtureDNSActivation.parse(try #require(root.contents()), now: now).expiresAt == now + lifetime)
    }

    @Test("no window left writes nothing")
    func noWindow() throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        #expect(throws: FixtureDNSStoreFailure.self) { try store.activate(entries: [entry], owner: owner, window: .milliseconds(900), now: now) }
        #expect(root.contents() == nil && !store.holdsRecord)
    }

    @Test("activation never replaces a record already in place")
    func neverReplaces() throws {
        let root = try Root()
        defer { root.remove() }
        try leftover(root, expiresAt: now + 60)
        let before = root.contents()
        let store = try root.acquire()
        #expect(throws: FixtureDNSStoreFailure.notOwned("a record appeared before the rename")) {
            try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
        }
        #expect(root.contents() == before && !store.holdsRecord)
        try store.withdraw()
        #expect(root.contents() == before)
    }

    @Test("a leftover is removed only when it validates in full and is expired or its owner is dead", arguments: [
        (Int64(-1), FixtureOwnerState.alive, "expired"), (-1, .unknown, "expired"), (600, .dead, "ownerDead"),
    ])
    func sweepRemoves(offset: Int64, owner state: FixtureOwnerState, reason: String) throws {
        let root = try Root()
        defer { root.remove() }
        try leftover(root, expiresAt: now + offset)
        let store = try root.acquire()
        #expect(try store.sweep(now: now, probe: StubProbe(answer: state)) == .removed(reason))
        #expect(root.contents() == nil)
        try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
    }

    @Test("a leftover edited in place while its owner is probed is kept")
    func sweepRechecksBytes() throws {
        let root = try Root()
        defer { root.remove() }
        try leftover(root, expiresAt: now + 600)
        let before = try #require(inode(root.record))
        let path = root.record
        let probe = ActingProbe {
            // Same inode, new bytes: another session's record now.
            let edited = try? FixtureDNSStore.encode(entries: [entry], owner: owner, expiresAt: now + 900)
            let handle = FileHandle(forWritingAtPath: path)
            try? handle?.truncate(atOffset: 0)
            try? handle?.write(contentsOf: edited ?? Data())
            try? handle?.close()
            return .dead
        }
        let store = try root.acquire()
        #expect(throws: FixtureDNSStoreFailure.notOwned("the record changed before removal")) {
            try store.sweep(now: now, probe: probe)
        }
        #expect(inode(root.record) == before)
        let kept = try FixtureDNSActivation.parse(try #require(root.contents()), now: now)
        #expect(kept.expiresAt == now + 900)
    }

    @Test("a leftover kept: owner alive or unknown, unexpired")
    func sweepKeepsLiveOwners() throws {
        for state in [FixtureOwnerState.alive, .unknown] {
            let root = try Root()
            defer { root.remove() }
            try leftover(root, expiresAt: now + 600)
            let before = root.contents()
            let store = try root.acquire()
            #expect(throws: FixtureDNSStoreFailure.self) { try store.sweep(now: now, probe: StubProbe(answer: state)) }
            #expect(root.contents() == before)
        }
    }

    @Test("an expired leftover that does not validate in full is kept")
    func sweepKeepsMalformedExpired() throws {
        let root = try Root()
        defer { root.remove() }
        var bad = entry
        bad.unusedPartners = ["192.0.2.53"]
        try leftover(root, expiresAt: now - 1, entries: [bad])
        // The clocked decoder alone would call it expired before looking at the entries.
        #expect(throws: FixtureDNSActivation.Refusal.expired) { try FixtureDNSActivation.parse(try #require(root.contents()), now: now) }
        let before = root.contents()
        let store = try root.acquire()
        #expect(throws: FixtureDNSStoreFailure.leftover("invalid: invalidEntry")) {
            try store.sweep(now: now, probe: StubProbe(answer: .dead))
        }
        #expect(root.contents() == before)
    }

    @Test("an unreadable leftover is kept")
    func sweepKeepsUnreadable() throws {
        let root = try Root()
        defer { root.remove() }
        try leftover(root, expiresAt: now - 1)
        #expect(chmod(root.record, 0o644) == 0)
        let store = try root.acquire()
        #expect(throws: FixtureDNSStoreFailure.leftover("unreadable: wrongMode")) {
            try store.sweep(now: now, probe: StubProbe(answer: .dead))
        }
        #expect(root.contents() != nil)
    }

    @Test("withdrawal keeps a record that is not the exact file written")
    func withdrawKeepsReplaced() throws {
        // Same inode, other bytes.
        do {
            let root = try Root()
            defer { root.remove() }
            let store = try root.acquire()
            try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
            let original = try #require(root.contents())
            let handle = try #require(FileHandle(forWritingAtPath: root.record))
            try handle.write(contentsOf: Data(original.reversed()))
            try handle.close()
            #expect(throws: FixtureDNSStoreFailure.notOwned("the record was replaced")) { try store.withdraw() }
            #expect(root.contents() != nil && store.holdsRecord)
        }
        // Same bytes, another inode (another session's run with an equal record).
        do {
            let root = try Root()
            defer { root.remove() }
            let store = try root.acquire()
            try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
            let original = try #require(root.contents())
            let first = inode(root.record)
            #expect(unlink(root.record) == 0)
            #expect(FileManager.default.createFile(atPath: root.record + ".other", contents: original))
            #expect(chmod(root.record + ".other", 0o600) == 0 && rename(root.record + ".other", root.record) == 0)
            #expect(inode(root.record) != first)
            #expect(throws: FixtureDNSStoreFailure.notOwned("the record was replaced")) { try store.withdraw() }
            #expect(root.contents() == original)
        }
        // Gone already: nothing to keep.
        do {
            let root = try Root()
            defer { root.remove() }
            let store = try root.acquire()
            try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
            #expect(unlink(root.record) == 0)
            try store.withdraw()
            #expect(!store.holdsRecord)
        }
    }

    @Test("a failure after the rename still leaves the record this session's to withdraw")
    func ownershipAfterRename() throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        struct Injected: Error {}
        store.hooks.afterRename = { throw Injected() }
        #expect(throws: FixtureDNSStoreFailure.self) { try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now) }
        #expect(store.holdsRecord && root.contents() != nil)
        #expect(throws: FixtureDNSStoreFailure.self) { try store.sweep(now: now + 10_000, probe: StubProbe(answer: .dead)) }
        try store.withdraw()
        #expect(root.contents() == nil && !store.holdsRecord)
    }

    @Test("withdrawal keeps the record this session's until the directory sync succeeds")
    func withdrawRetriesSync() throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
        let calls = SyncCalls()
        store.hooks.syncDirectory = { descriptor in
            calls.count += 1
            if calls.failNext > 0 { calls.failNext -= 1; errno = EIO; return -1 }
            return fsync(descriptor)
        }
        calls.failNext = 1
        #expect(throws: FixtureDNSStoreFailure.io("sync the fixture directory", EIO)) { try store.withdraw() }
        // Unlinked but not proven durable: still this session's.
        #expect(root.contents() == nil && store.holdsRecord && calls.count == 1)
        try store.withdraw()
        #expect(!store.holdsRecord && calls.count == 2)
        try store.withdraw()
        #expect(calls.count == 2)
    }

    @Test("an invalid request is refused before anything is written", arguments: [
        FixtureDNSEntryInput(profileID: entry.profileID, host: entry.host, port: entry.port, serverPin: "not-a-pin",
                             servers: entry.servers, domains: entry.domains, unusedPartners: entry.unusedPartners),
        FixtureDNSEntryInput(profileID: "not-a-profile", host: entry.host, port: entry.port, serverPin: entry.serverPin,
                             servers: entry.servers, domains: entry.domains, unusedPartners: entry.unusedPartners),
    ])
    func validatesBeforePublishing(_ bad: FixtureDNSEntryInput) throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        do {
            try store.activate(entries: [bad], owner: owner, window: .seconds(600), now: now)
            Issue.record("an invalid entry was activated")
        } catch .invalidRequest(let reason) {
            #expect(reason.hasPrefix("does not validate"))
        } catch {
            Issue.record("unexpected \(error)")
        }
        var info = stat()
        #expect(root.contents() == nil && !store.holdsRecord)
        #expect(lstat(root.directory + "/" + FixtureDNSStore.temporaryName, &info) != 0)
        try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
    }

    @Test("a stale temporary file from a session that died mid-write does not block activation")
    func staleTemporary() throws {
        let root = try Root()
        defer { root.remove() }
        let store = try root.acquire()
        let temporary = root.directory + "/" + FixtureDNSStore.temporaryName
        #expect(FileManager.default.createFile(atPath: temporary, contents: Data("partial".utf8)))
        try store.activate(entries: [entry], owner: owner, window: .seconds(600), now: now)
        var info = stat()
        #expect(lstat(temporary, &info) != 0)
    }
}

@Suite("Fixture DNS: the broker's owner probe", .serialized)
struct FixtureOwnerProbeTests {
    private func start(of pid: pid_t) throws -> (seconds: Int64, micros: Int32) {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        #expect(proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size)
        return (Int64(info.pbi_start_tvsec), Int32(info.pbi_start_tvusec))
    }

    private func owner(_ pid: pid_t, _ start: (seconds: Int64, micros: Int32)) -> FixtureDNSActivation.Owner {
        FixtureDNSActivation.Owner(runID: UUID(), pid: pid, startSeconds: start.seconds, startMicroseconds: start.micros)
    }

    @Test("this process at its start is alive; another start is dead; another user is unknown")
    func currentProcess() throws {
        let probe = ProcessFixtureOwnerProbe(expectedUID: getuid())
        let me = try start(of: getpid())
        #expect(probe.state(of: owner(getpid(), me)) == .alive)
        #expect(probe.state(of: owner(getpid(), (me.seconds, (me.micros + 1) % 1_000_000))) == .dead)
        #expect(probe.state(of: owner(getpid(), (me.seconds - 1, me.micros))) == .dead)
        #expect(ProcessFixtureOwnerProbe(expectedUID: getuid() + 1).state(of: owner(getpid(), me)) == .unknown)
    }

    @Test("a zombie is dead, and so is a reaped process")
    func zombieThenGone() throws {
        var pid: pid_t = 0
        // Alive long enough to read its start time, even on a loaded host.
        let arguments: [UnsafeMutablePointer<CChar>?] = [strdup("/bin/sleep"), strdup("0.5"), nil]
        defer { arguments.forEach { free($0) } }
        #expect(posix_spawn(&pid, "/bin/sleep", nil, nil, arguments, nil) == 0)
        let started = try start(of: pid)
        let probe = ProcessFixtureOwnerProbe(expectedUID: getuid())
        // Unreaped, it lingers as a zombie once it exits: Darwin then answers
        // the BSD info query with ESRCH, while the PID still takes signal 0.
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let limit = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < limit, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size {
            usleep(10_000)
        }
        #expect(kill(pid, 0) == 0)
        #expect(probe.state(of: owner(pid, started)) == .dead)
        var status: Int32 = 0
        #expect(waitpid(pid, &status, 0) == pid)
        #expect(probe.state(of: owner(pid, started)) == .dead)
    }
}
