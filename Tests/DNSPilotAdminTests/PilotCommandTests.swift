import Darwin
@testable import DNSPilotAdminCore
import FixtureDNSRecord
import Foundation
import Testing
import VPNCore

// Unprivileged: the sandbox state directory belongs to the test user.
// Synthetic documentation values only.

private let now: Int64 = 1_800_000_000
private let profileA = "6f9619ff-8b86-4011-b42d-00c04fc964ff", profileB = "6f9619ff-8b86-4011-b42d-00c04fc964fe"
private let profileC = "6f9619ff-8b86-4011-b42d-00c04fc964fd"

private final class Sandbox {
    let root = NSTemporaryDirectory() + "zeo-pilot-\(UUID().uuidString)"
    var output: [String] = []
    var answers: [String?] = []
    var onAsk: (() -> Void)?
    var time = now
    var interactive = true
    var pilot: String { root + "/dns-pilot" }

    init(armed: Bool = true) throws {
        try #require(mkdir(root, 0o700) == 0)
        if armed { try #require(mkdir(pilot, 0o700) == 0) }
    }
    deinit { try? FileManager.default.removeItem(atPath: root) }

    func run(_ arguments: String...) -> Int32 {
        PilotCommand(rootPath: root, owner: getuid(), uid: 501, now: { self.time }, interactive: interactive, print: { self.output.append($0) }, ask: { _ in
            self.onAsk?()
            return self.answers.isEmpty ? nil : self.answers.removeFirst()
        }).run(arguments)
    }

    func propose(_ profile: String = profileA, uid: UInt32 = 501, domains: [String] = ["corp.example"], mode: mode_t = 0o600) throws {
        let subject = try #require(DNSPilotSubject(
            profileID: ProfileID(rawValue: profile)!, endpoint: try VPNEndpoint(host: "vpn.example.com", port: 443),
            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
            servers: [IPAddressLiteral(rawValue: "198.51.100.53")!], domains: domains.map { DNSDomain(rawValue: $0)! }))
        let path = pilot + "/" + DNSPilotProposal.fileName(for: profile)
        try? FileManager.default.removeItem(atPath: path)
        let bytes = try #require(DNSPilotProposal(uid: uid, proposedAt: now, subject: subject)).encoded()
        try #require(FileManager.default.createFile(atPath: path, contents: bytes) && chmod(path, mode) == 0)
    }

    var grant: DNSPilotGrant? {
        (try? Data(contentsOf: URL(fileURLWithPath: pilot + "/grant.json"))).flatMap { try? DNSPilotGrant.parse($0, now: time) }
    }
    var files: [String] { ((try? FileManager.default.contentsOfDirectory(atPath: pilot)) ?? []).sorted() }
}

@Suite("DNS pilot approval command")
struct PilotCommandTests {
    @Test("arm creates only a private, empty directory; before it nothing else works")
    func arm() throws {
        let box = try Sandbox(armed: false)
        #expect(box.run("approve") == 1 && box.run("status") == 1 && box.run("revoke") == 1)
        #expect(!FileManager.default.fileExists(atPath: box.pilot))
        #expect(box.run("arm") == 0 && box.run("arm") == 0 && box.files.isEmpty)
        var info = stat()
        #expect(stat(box.pilot, &info) == 0 && info.st_mode & 0o777 == 0o700)
    }

    @Test("approve shows every value, writes exactly it for this user, and clears the proposals")
    func approve() throws {
        let box = try Sandbox()
        try box.propose()
        try box.propose(profileB, domains: ["lab.example"])
        box.answers = ["yes"]
        #expect(box.run("approve", "--days", "7") == 0)
        let grant = try #require(box.grant)
        #expect(grant.uid == 501 && grant.expiresAt == now + 7 * 86_400 && Set(grant.entries.map(\.profileID.rawValue)) == [profileA, profileB])
        #expect(box.files == ["grant.json"])
        let shown = box.output.joined(separator: "\n")
        for value in [profileA, profileB, "vpn.example.com", "198.51.100.53", "corp.example", "lab.example", "pin-sha256:"] {
            #expect(shown.contains(value))
        }
        var info = stat()
        #expect(stat(box.pilot + "/grant.json", &info) == 0 && info.st_mode & 0o7777 == 0o600)
    }

    @Test("anything but yes writes nothing", arguments: ["no", "y", "YES", " yes", "", nil])
    func declined(answer: String?) throws {
        let box = try Sandbox()
        try box.propose()
        box.answers = [answer]
        let before = box.files
        #expect(box.run("approve") == 1 && box.grant == nil && box.files == before)
    }

    @Test("a proposal that changes or goes while it is being read is not approved", arguments: [false, true])
    func changedDuringReview(removed: Bool) throws {
        let box = try Sandbox()
        try box.propose()
        box.answers = ["yes"]
        box.onAsk = {
            if removed { unlink(box.pilot + "/" + DNSPilotProposal.fileName(for: profileA)) } else { try? box.propose(domains: ["other.example"]) }
        }
        #expect(box.run("approve") == 1 && box.grant == nil && !box.files.contains { $0.hasPrefix("grant") })
    }

    /// The helper's side: one try at the directory's lock, never waiting.
    private func helperCanLock(_ box: Sandbox) -> Bool {
        let fd = open(box.pilot, O_RDONLY | O_DIRECTORY)
        defer { close(fd) }
        return flock(fd, LOCK_EX | LOCK_NB) == 0
    }

    @Test("the lock is free while the user reads, and held from the last check through the rename and the removals")
    func locking() throws {
        let box = try Sandbox()
        try box.propose()
        var whileAsking = false
        box.onAsk = { whileAsking = self.helperCanLock(box) }
        box.answers = ["no"]
        #expect(box.run("approve") == 1 && whileAsking)
        let store = try PilotStore.open(rootPath: box.root, owner: getuid())
        let reviewed = try store.proposals(uid: 501)
        let grant = try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: now, expiresAt: now + 60, entries: reviewed.map(\.proposal.subject)))
        var whileCommitting = true
        store.beforeRename = { whileCommitting = self.helperCanLock(box) }
        try store.commit(grant, reviewed: reviewed, replacing: nil, now: now)
        #expect(!whileCommitting && box.grant == grant && helperCanLock(box))
    }

    @Test("a directory that stays locked stops the command; without a terminal nothing is approved")
    func busyOrPiped() throws {
        let box = try Sandbox()
        try box.propose()
        box.interactive = false
        box.answers = ["yes"]
        #expect(box.run("approve") == 1 && box.grant == nil && box.answers.count == 1)
        box.interactive = true
        let fd = open(box.pilot, O_RDONLY | O_DIRECTORY)
        #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
        #expect(box.run("approve") == 1 && box.grant == nil)
        close(fd)
        #expect(box.run("approve") == 0 && box.grant != nil)
    }

    @Test("an approval replaced while the user reads is not overwritten")
    func standingChanged() throws {
        let box = try Sandbox()
        try box.propose()
        box.answers = ["yes"]
        #expect(box.run("approve") == 0)
        try box.propose(profileB, domains: ["lab.example"])
        box.onAsk = { unlink(box.pilot + "/grant.json") }
        box.answers = ["yes"]
        #expect(box.run("approve") == 1 && box.grant == nil && box.files.count == 1)
    }

    @Test("a second approval keeps the standing one for another profile, and a third profile is refused")
    func merging() throws {
        let box = try Sandbox()
        try box.propose()
        box.answers = ["yes"]
        #expect(box.run("approve") == 0)
        let first = try #require(box.grant)
        try box.propose(profileB, domains: ["lab.example"])
        box.answers = ["yes"]
        #expect(box.run("approve") == 0)
        let second = try #require(box.grant)
        #expect(second.id != first.id && second.entries.count == 2)
        try box.propose(profileC, domains: ["third.example"])
        box.answers = ["yes"]
        #expect(box.run("approve") == 1 && box.grant == second)
    }

    @Test("limited to one profile, any other one waiting, approved or arriving while the user reads refuses the whole")
    func onlyOne() throws {
        let box = try Sandbox()
        try box.propose()
        box.answers = ["yes"]
        // Arrives after the list was shown: caught under the commit's own lock.
        box.onAsk = { try? box.propose(profileB, domains: ["lab.example"]) }
        #expect(box.run("approve", "--only", profileA) == 1 && box.grant == nil && box.files.count == 2)
        #expect(box.output.contains { $0.contains("another VPN asked for approval") })
        // Already waiting: refused before anything is asked.
        box.onAsk = nil
        box.answers = ["yes"]
        #expect(box.run("approve", "--only", profileA) == 1 && box.grant == nil && box.answers.count == 1)
        unlink(box.pilot + "/" + DNSPilotProposal.fileName(for: profileB))
        #expect(box.run("approve", "--days", "7", "--only", profileA) == 0)
        let grant = try #require(box.grant)
        #expect(grant.entries.map(\.profileID.rawValue) == [profileA] && grant.expiresAt == now + 7 * 86_400)
        // The approved one is another than the one asked for.
        try box.propose(profileB, domains: ["lab.example"])
        box.answers = ["yes"]
        #expect(box.run("approve", "--only", profileB) == 1 && box.grant == grant)
    }

    @Test("limited to one profile, another user's valid approval is never replaced, by the command or under the commit's lock")
    func otherUsersGrant() throws {
        let box = try Sandbox()
        try box.propose()
        let store = try PilotStore.open(rootPath: box.root, owner: getuid())
        let reviewed = try store.proposals(uid: 501), entries = reviewed.map(\.proposal.subject)
        let theirs = try #require(DNSPilotGrant(id: UUID(), uid: 502, issuedAt: now, expiresAt: now + 60, entries: entries))
        try store.commit(theirs, reviewed: [], replacing: nil, now: now)
        let standing = try store.grant(now: now).bytes, before = box.files
        box.answers = ["yes"]
        #expect(box.run("approve", "--only", profileA) == 1 && box.answers.count == 1)
        // Even with the standing bytes known, the store itself refuses.
        let mine = try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: now, expiresAt: now + 60, entries: entries))
        #expect(throws: PilotStoreFailure.otherUser) {
            try store.commit(mine, reviewed: reviewed, replacing: standing, only: ProfileID(rawValue: profileA)!, now: now)
        }
        #expect(box.grant == theirs && box.files == before)
        // An expired one protects nobody.
        box.time = now + 61
        #expect(box.run("approve", "--only", profileA) == 0 && box.grant?.uid == 501)
    }

    @Test("another user's proposal is neither shown nor approved; an untrusted file stops the command")
    func otherFiles() throws {
        let box = try Sandbox()
        try box.propose(uid: 502)
        box.answers = ["yes"]
        #expect(box.run("approve") == 1 && box.grant == nil && !box.output.joined().contains(profileA))
        try box.propose(profileB, mode: 0o644)
        #expect(box.run("approve") == 1 && box.grant == nil)
        #expect(chmod(box.pilot, 0o755) == 0 && box.run("status") == 1)
    }

    @Test("status and revoke; competing names are pointed out; bad arguments change nothing")
    func rest() throws {
        let box = try Sandbox()
        try box.propose()
        try box.propose(profileB, domains: ["dev.example", "corp.example"])
        box.answers = ["yes"]
        #expect(box.run("approve") == 0 && box.output.contains { $0.hasPrefix("Note: two VPNs want competing names") })
        #expect(box.run("status") == 0 && box.output.contains { $0.hasPrefix("Approved until") })
        #expect(box.run("revoke") == 0 && box.grant == nil && box.files.isEmpty && box.run("revoke") == 0)
        for arguments in [["approve", "--days", "31"], ["approve", "--days", "0"], ["approve", "now"], ["approve", "--only"], ["approve", "--only", "x"], ["approve", "--days", "7", "--days", "7"], ["status", "x"], []] {
            let command = PilotCommand(rootPath: box.root, owner: getuid(), uid: 501, now: { now }, interactive: true, print: { _ in }, ask: { _ in "yes" })
            #expect(command.run(arguments) == 2)
        }
        #expect(box.files.isEmpty)
    }
}
