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

    func run(_ arguments: String...) -> Int32 { run(arguments) }

    func run(_ arguments: [String]) -> Int32 {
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
        #expect(box.output.contains { $0.contains("no longer exactly the ones asked for") })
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

    @Test("beside an approved profile: exactly the two, that one's entry unchanged, and only the new one waiting")
    func beside() throws {
        let box = try Sandbox()
        try box.propose(profileB, domains: ["lab.example"])
        // Nothing is approved yet to stand beside; nothing is asked.
        box.answers = ["yes"]
        #expect(box.run("approve", "--only", profileB, "--beside", profileA) == 1 && box.grant == nil && box.answers.count == 1)
        unlink(box.pilot + "/" + DNSPilotProposal.fileName(for: profileB))
        try box.propose()
        #expect(box.run("approve", "--only", profileA) == 0)
        let first = try #require(box.grant)
        // Without `beside`, the approved one is in the way.
        try box.propose(profileB, domains: ["lab.example"])
        box.answers = ["yes"]
        #expect(box.run("approve", "--only", profileB) == 1 && box.grant == first)
        // The approved one wants something new too: before asking, then while the user reads.
        try box.propose(domains: ["other.example"])
        #expect(box.run("approve", "--only", profileB, "--beside", profileA) == 1 && box.grant == first && box.answers.count == 1)
        unlink(box.pilot + "/" + DNSPilotProposal.fileName(for: profileA))
        for late in [profileA, profileC] {
            box.answers = ["yes"]
            box.onAsk = { try? box.propose(late, domains: ["other.example"]) }
            #expect(box.run("approve", "--only", profileB, "--beside", profileA) == 1 && box.grant == first && box.answers.isEmpty)
            unlink(box.pilot + "/" + DNSPilotProposal.fileName(for: late))
        }
        box.onAsk = nil
        // Competing names are refused here, not only pointed out.
        try box.propose(profileB, domains: ["corp.example"])
        box.answers = ["yes"]
        #expect(box.run("approve", "--only", profileB, "--beside", profileA) == 1 && box.grant == first && box.answers.count == 1)
        try box.propose(profileB, domains: ["lab.example"])
        #expect(box.run("approve", "--days", "7", "--only", profileB, "--beside", profileA) == 0)
        let both = try #require(box.grant)
        #expect(Set(both.entries.map(\.profileID.rawValue)) == [profileA, profileB] && both.entries.contains(first.entries[0]))
        #expect(both.id != first.id && box.files == ["grant.json"])
    }

    @Test("added names: shown apart, written for the named profile only, kept beside it, and refused when they compete or cannot be used")
    func addedNames() throws {
        let box = try Sandbox()
        try box.propose()
        for bad in [["approve", "--also", "extra.example"], ["approve", "--only", profileA, "--also", "Extra.example"], ["approve", "--only", profileA, "--also"]] {
            box.answers = ["yes"]
            #expect(box.run(bad) == 2 && box.answers.count == 1)
        }
        for bad in ["corp.example", "example", "printer.local", "2.0.192.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa"] {
            #expect(box.run("approve", "--only", profileA, "--also", bad) == 1 && box.grant == nil && box.answers.count == 1)
        }
        #expect(box.run("approve", "--only", profileA, "--also", "extra.example", "--also", "two.example") == 0)
        let first = try #require(box.grant)
        #expect(first.entries[0].domains.map(\.rawValue) == ["corp.example"])
        #expect(first.entries[0].extraDomains.map(\.rawValue) == ["extra.example", "two.example"])
        #expect(box.output.contains("    names    corp.example") && box.output.contains("    added    extra.example, two.example"))
        // The other profile may not take a name below an added one, nor add one that competes.
        box.answers = ["yes"]
        try box.propose(profileB, domains: ["a.extra.example"])
        #expect(box.run("approve", "--only", profileB, "--beside", profileA) == 1 && box.grant == first)
        try box.propose(profileB, domains: ["lab.example"])
        #expect(box.run("approve", "--only", profileB, "--beside", profileA, "--also", "a.extra.example") == 1 && box.grant == first && box.answers.count == 1)
        #expect(box.run("approve", "--only", profileB, "--beside", profileA, "--also", "more.example") == 0)
        let both = try #require(box.grant)
        #expect(both.entries.contains(first.entries[0]) && both.entries.first { $0.profileID.rawValue == profileB }?.extraDomains.map(\.rawValue) == ["more.example"])
    }

    @Test("the commit's lock refuses added names that are not exactly the ones shown")
    func addedNamesUnderTheLock() throws {
        let box = try Sandbox()
        try box.propose()
        let store = try PilotStore.open(rootPath: box.root, owner: getuid())
        let reviewed = try store.proposals(uid: 501), asked = try #require(reviewed.first).proposal.subject
        let shown = [DNSDomain(rawValue: "extra.example")!], other = [DNSDomain(rawValue: "other.example")!]
        func commit(_ extra: [DNSDomain], also: [DNSDomain]) throws {
            let entry = try #require(asked.adding(extra))
            let grant = try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: now, expiresAt: now + 60, entries: [entry]))
            try store.commit(grant, reviewed: reviewed, replacing: nil, scope: .only(asked.profileID, also: also), now: now)
        }
        for (extra, also) in [(other, shown), ([], shown), (shown, []), (shown + other, shown)] {
            #expect(throws: PilotStoreFailure.changed(DNSPilotProposal.fileName(for: profileA))) { try commit(extra, also: also) }
            #expect(box.grant == nil)
        }
        try commit(shown, also: shown)
        #expect(box.grant?.entries.first?.extraDomains == shown)
    }

    @Test("beside an approved profile, the commit's lock refuses a changed kept entry, a third profile and another user's approval")
    func besideUnderTheLock() throws {
        let box = try Sandbox()
        try box.propose()
        box.answers = ["yes"]
        #expect(box.run("approve") == 0)
        let store = try PilotStore.open(rootPath: box.root, owner: getuid())
        let first = try #require(box.grant), standing = try store.grant(now: now).bytes, kept = first.entries[0]
        try box.propose(profileB, domains: ["lab.example"])
        let reviewed = try store.proposals(uid: 501), new = reviewed[0].proposal.subject
        let altered = try #require(DNSPilotSubject(profileID: kept.profileID, endpoint: kept.endpoint, serverPin: kept.serverPin,
                                                   servers: kept.servers, domains: [DNSDomain(rawValue: "other.example")!]))
        let scope = PilotScope.only(new.profileID, beside: kept.profileID)
        for (uid, entries, failure) in [(UInt32(501), [new, altered], PilotStoreFailure.otherProfile), (501, [new], .otherProfile), (502, [new, kept], .otherUser)] {
            let grant = try #require(DNSPilotGrant(id: UUID(), uid: uid, issuedAt: now, expiresAt: now + 60, entries: entries))
            #expect(throws: failure) { try store.commit(grant, reviewed: reviewed, replacing: standing, scope: scope, now: now) }
            #expect(box.grant == first && box.files.count == 2)
        }
        // Other values than the ones proposed, though the proposal itself is the reviewed one.
        let invented = try #require(DNSPilotSubject(profileID: new.profileID, endpoint: new.endpoint, serverPin: new.serverPin,
                                                    servers: [IPAddressLiteral(rawValue: "203.0.113.53")!], domains: new.domains))
        let files = box.files, proposalName = reviewed[0].name
        for only in [scope, .only(new.profileID)] {
            let entries = only == scope ? [invented, kept] : [invented]
            let grant = try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: now, expiresAt: now + 60, entries: entries))
            #expect(throws: PilotStoreFailure.changed(proposalName)) { try store.commit(grant, reviewed: reviewed, replacing: standing, scope: only, now: now) }
            #expect(box.grant == first && box.files == files)
        }
        let grant = try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: now, expiresAt: now + 60, entries: [new, kept]))
        // The proposal waiting is not the one reviewed.
        #expect(throws: PilotStoreFailure.changed(proposalName)) { try store.commit(grant, reviewed: [], replacing: standing, scope: scope, now: now) }
        #expect(try box.grant == first && box.files == files && store.proposals(uid: 501) == reviewed)
        // Equal or nested names, in either direction.
        for (mine, theirs) in [("lab.example", "lab.example"), ("a.lab.example", "lab.example"), ("lab.example", "a.lab.example")] {
            let other = try Sandbox()
            try other.propose(domains: [theirs])
            other.answers = ["yes"]
            #expect(other.run("approve") == 0)
            try other.propose(profileB, domains: [mine])
            let store = try PilotStore.open(rootPath: other.root, owner: getuid()), before = try #require(other.grant), files = other.files
            let asked = try store.proposals(uid: 501)
            let grant = try #require(DNSPilotGrant(id: UUID(), uid: 501, issuedAt: now, expiresAt: now + 60, entries: asked.map(\.proposal.subject) + before.entries))
            #expect(throws: PilotStoreFailure.competingNames) {
                try store.commit(grant, reviewed: asked, replacing: store.grant(now: now).bytes, scope: scope, now: now)
            }
            #expect(try other.grant == before && other.files == files && store.proposals(uid: 501) == asked)
        }
        try store.commit(grant, reviewed: reviewed, replacing: standing, scope: scope, now: now)
        #expect(box.grant == grant)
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
            try store.commit(mine, reviewed: reviewed, replacing: standing, scope: .only(ProfileID(rawValue: profileA)!), now: now)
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
        for arguments in [["approve", "--days", "31"], ["approve", "--days", "0"], ["approve", "now"], ["approve", "--only"], ["approve", "--only", "x"], ["approve", "--beside", profileA], ["approve", "--only", profileA, "--beside", profileA], ["approve", "--only", profileA, "--beside"], ["approve", "--days", "7", "--days", "7"], ["status", "x"], []] {
            let command = PilotCommand(rootPath: box.root, owner: getuid(), uid: 501, now: { now }, interactive: true, print: { _ in }, ask: { _ in "yes" })
            #expect(command.run(arguments) == 2)
        }
        #expect(box.files.isEmpty)
    }
}
