#if ZEOVPN_ROUTE_SLICE
import Darwin
import FixtureDNSRecord
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The user's own decisions about a VPN's names: the record, and its files
// beside the lease journal. Unprivileged: the sandbox store's owner is the
// test user. Synthetic documentation values only.

private let now: Int64 = 1_800_000_000
private let profile = ProfileID(rawValue: "6f9619ff-8b86-4011-b42d-00c04fc964ff")!
private let otherProfile = ProfileID(rawValue: "6f9619ff-8b86-4011-b42d-00c04fc964fe")!
private let pin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!

private func subject(_ id: ProfileID = profile, host: String = "vpn.example.com", server: String = "198.51.100.53", domains: [String] = ["corp.example"],
                     own: [String] = [], extra: [String] = []) throws -> DNSPilotSubject {
    func names(_ texts: [String]) throws -> [DNSDomain] { try texts.map { try #require(DNSDomain(rawValue: $0)) } }
    return try #require(DNSPilotSubject(profileID: id, endpoint: try VPNEndpoint(host: host, port: 443), serverPin: pin,
                                        servers: [try #require(IPAddressLiteral(rawValue: server))], domains: names(domains),
                                        profileDomains: names(own), extraDomains: names(extra)))
}

private func approval(uid: UInt32 = 501, _ subject: DNSPilotSubject) throws -> DNSApproval {
    try #require(DNSApproval(uid: uid, profileID: subject.profileID, decidedAt: now, decision: .approved(subject)))
}

@Suite("Route slice: names approved in the app")
struct DNSApprovalTests {
    @Test("both decisions read back as written, and only for their own user and profile")
    func roundTrip() throws {
        let taken = try #require(DNSApproval(uid: 501, profileID: profile, decidedAt: now, decision: .takenBack))
        for record in [try approval(subject(own: ["added.example"])), taken] {
            let data = try record.encoded()
            #expect(DNSApproval.parse(data, uid: 501, profileID: profile) == record)
            #expect(DNSApproval.parse(data, uid: 502, profileID: profile) == nil)
            #expect(DNSApproval.parse(data, uid: 501, profileID: otherProfile) == nil)
        }
    }

    @Test("a record names no root, no other profile and no name that nobody asked for")
    func bounds() throws {
        let one = try subject()
        func make(uid: UInt32 = 501, at time: Int64 = now, _ subject: DNSPilotSubject) -> DNSApproval? {
            DNSApproval(uid: uid, profileID: profile, decidedAt: time, decision: .approved(subject))
        }
        #expect(make(one) != nil)
        #expect(make(uid: 0, one) == nil && make(at: 0, one) == nil)
        #expect(try make(subject(otherProfile)) == nil && make(subject(extra: ["more.example"])) == nil)
    }

    @Test("anything unknown, missing or contradictory is no record")
    func strict() throws {
        func parsed(_ edit: (inout [String: Any]) -> Void) throws -> DNSApproval? {
            var root = try #require(try JSONSerialization.jsonObject(with: approval(subject()).encoded()) as? [String: Any])
            edit(&root)
            return DNSApproval.parse(try JSONSerialization.data(withJSONObject: root), uid: 501, profileID: profile)
        }
        #expect(try parsed { _ in } != nil)
        for key in ["version", "uid", "profileID", "decidedAt", "decision", "subject"] {
            #expect(try parsed { $0[key] = nil } == nil, "\(key)")
        }
        #expect(try parsed { $0["version"] = 2 } == nil && parsed { $0["more"] = 1 } == nil && parsed { $0["decision"] = "yes" } == nil)
        // Taken back, yet with something approved.
        #expect(try parsed { $0["decision"] = "takenBack" } == nil)
        let whole = try approval(subject()).encoded()
        #expect(DNSApproval.parse(whole.prefix(whole.count / 2), uid: 501, profileID: profile) == nil)
        #expect(DNSApproval.parse(Data(), uid: 501, profileID: profile) == nil)
    }

    @Test("only the approved connection gets names; a new name of the user is left out alone")
    func names() throws {
        let record = try approval(subject(own: ["added.example"]))
        #expect(try record.extraDomains(for: subject(own: ["added.example"]))?.map(\.rawValue) == ["added.example"])
        #expect(try record.extraDomains(for: subject(own: ["added.example", "new.example"]))?.map(\.rawValue) == ["added.example"])
        #expect(try record.extraDomains(for: subject())?.isEmpty == true)
        for changed in [try subject(host: "other.example.com"), try subject(server: "198.51.100.61"), try subject(domains: ["corp.example", "lab.example"])] {
            #expect(record.extraDomains(for: changed) == nil)
        }
        let taken = try #require(DNSApproval(uid: 501, profileID: profile, decidedAt: now, decision: .takenBack))
        #expect(try taken.extraDomains(for: subject()) == nil)
    }
}

@Suite("Route slice: the files of names approved in the app")
struct DNSApprovalStoreTests {
    private struct Opened {
        let sandbox: LeaseStoreSandbox
        let store: LeaseStore
        var folder: String { sandbox.root + "/dns-approvals" }
        init() throws {
            sandbox = try LeaseStoreSandbox()
            try sandbox.prepareRoot()
            store = try LeaseStore.open(root: sandbox.root, expectedOwnerUID: getuid(), fileSystem: sandbox.fileSystem)
        }
        func arm() { #expect(mkdir(sandbox.root + "/dns-pilot", 0o700) == 0) }
        func read(uid: UInt32 = 501, _ id: ProfileID = profile) -> DNSApproval? {
            guard case .bytes(let data) = store.readApproval(uid: uid, profileID: id) else { return nil }
            return DNSApproval.parse(data, uid: uid, profileID: id)
        }
        func mode(_ path: String) -> mode_t? { var info = stat(); return lstat(path, &info) == 0 ? info.st_mode & 0o7777 : nil }
    }

    @Test("the first approval makes a private folder; each user and profile has a file of its own")
    func writes() throws {
        let opened = try Opened()
        #expect(opened.store.readApproval(uid: 501, profileID: profile) == .absent)
        let first = try approval(subject()), second = try approval(subject(otherProfile)), theirs = try approval(uid: 502, subject())
        #expect(opened.store.writeApproval(first) == .saved && opened.store.writeApproval(second) == .saved && opened.store.writeApproval(theirs) == .saved)
        #expect(opened.read() == first && opened.read(otherProfile) == second && opened.read(uid: 502) == theirs)
        #expect(opened.mode(opened.folder) == 0o700)
        #expect(opened.mode(opened.folder + "/" + DNSApproval.fileName(uid: 501, profileID: profile)) == 0o600)
        let changed = try approval(subject(domains: ["lab.example"]))
        #expect(opened.store.writeApproval(changed) == .saved && opened.read() == changed)
        #expect(try FileManager.default.contentsOfDirectory(atPath: opened.folder).count == 3)
    }

    @Test("a folder that others can enter is neither read nor written")
    func untrusted() throws {
        let opened = try Opened(), record = try approval(subject())
        #expect(opened.store.writeApproval(record) == .saved && chmod(opened.folder, 0o755) == 0)
        #expect(opened.store.readApproval(uid: 501, profileID: profile) == .refused(.wrongMode))
        #expect(opened.store.writeApproval(record) == .unchanged)
        #expect(opened.store.takeBackApproval(uid: 501, profileID: profile, now: now, grant: .none) == .notSaved)
    }

    @Test("a leftover of a write that stopped halfway changes nothing")
    func leftover() throws {
        let opened = try Opened(), record = try approval(subject())
        #expect(opened.store.writeApproval(record) == .saved)
        #expect(FileManager.default.createFile(atPath: opened.folder + "/approval.new", contents: Data("{".utf8)))
        #expect(opened.read() == record)
        #expect(try opened.store.writeApproval(approval(subject(otherProfile))) == .saved && opened.read() == record && opened.read(otherProfile) != nil)
    }

    @Test("the number of records is bounded; one that is there can still change")
    func bounded() throws {
        let opened = try Opened(), record = try approval(subject())
        #expect(opened.store.writeApproval(record) == .saved)
        for index in 1..<LeaseStore.maximumApprovals {
            #expect(FileManager.default.createFile(atPath: opened.folder + "/approval-501-\(index)", contents: Data()))
        }
        #expect(try opened.store.writeApproval(approval(subject(otherProfile))) == .unchanged)
        #expect(opened.store.writeApproval(record) == .saved)
        // Another user has room of their own.
        #expect(try opened.store.writeApproval(approval(uid: 502, subject())) == .saved)
        // Without the administrator's folder decisions to take back make room;
        // with it they all stay, and one that a grant names still fits.
        let third = try #require(ProfileID(rawValue: "00000000-0000-4000-8000-0000000000c3"))
        func retake(_ id: ProfileID, _ grant: LeaseStore.GrantConcern) -> LeaseStore.TakingBack { opened.store.takeBackApproval(uid: 501, profileID: id, now: now, grant: grant) }
        #expect(retake(profile, .none) == .takenBack)
        opened.arm()
        #expect(try opened.store.writeApproval(approval(subject(otherProfile))) == .unchanged && retake(third, .unknown) == .notSaved)
        #expect(retake(third, .named) == .takenBack && opened.read()?.decision == .takenBack)
        #expect(rmdir(opened.sandbox.root + "/dns-pilot") == 0)
        #expect(try opened.store.writeApproval(approval(subject(otherProfile))) == .saved && opened.read() == nil && opened.read(third) == nil)
    }

    @Test("taking back is written down for a profile with a decision or a grant, and only for those", arguments: [LeaseStore.GrantConcern.none, .named, .unknown])
    func takingBack(grant: LeaseStore.GrantConcern) throws {
        let opened = try Opened()
        func takeBack() -> LeaseStore.TakingBack { opened.store.takeBackApproval(uid: 501, profileID: profile, now: now, grant: grant) }
        if grant == .none {
            #expect(takeBack() == .absent && opened.mode(opened.folder) == nil)
            #expect(try opened.store.writeApproval(approval(subject())) == .saved)
        }
        #expect(takeBack() == .takenBack && opened.read()?.decision == .takenBack)
        #expect(takeBack() == .takenBack)
        // The folder appears only later: the decision is still there.
        opened.arm()
        #expect(opened.read()?.decision == .takenBack)
        #expect(try opened.store.writeApproval(approval(subject())) == .saved && opened.read()?.decision == .approved(subject()))
    }
}
#endif
