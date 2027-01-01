import Darwin
import FixtureDNSRecord
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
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
    let address = try #require(IPAddressLiteral(rawValue: server))
    return try #require(DNSPilotSubject(profileID: id, endpoint: try VPNEndpoint(host: host, port: 443), serverPin: pin,
                                        servers: [address], domains: names(domains),
                                        profileDomains: names(own), extraDomains: names(extra)))
}

private let otherPin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A=")!

private func gateways(_ hosts: [String] = ["vpn.example.com", "backup.example.com"], keys: [ServerPin] = [pin]) throws -> ProfileGateways {
    try #require(ProfileGateways(endpoints: hosts.map { try VPNEndpoint(host: $0, port: 443) }, keys: keys))
}

private func yes(_ subject: DNSPilotSubject, _ gateways: ProfileGateways? = nil, at time: Int64 = now) throws -> DNSApproval.Yes {
    try #require(DNSApproval.Yes(subject, gateways: gateways ?? ownGateway(subject), approvedAt: time))
}

/// The subject's own server and key alone.
private func ownGateway(_ subject: DNSPilotSubject) throws -> ProfileGateways {
    try #require(ProfileGateways(endpoints: [subject.endpoint], checks: [subject.serverCheck]))
}

private func approval(uid: UInt32 = 501, _ subject: DNSPilotSubject, _ gateways: ProfileGateways? = nil) throws -> DNSApproval {
    try #require(DNSApproval(uid: uid, profileID: subject.profileID, decidedAt: now, decision: .approved([yes(subject, gateways)])))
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

    @Test("a yes for a key never covers an OpenVPN profile's rules, nor the other way round; other rules ask again")
    func kindsOfCheck() throws {
        func rules(_ pair: String) throws -> ServerCheck { .openVPNTrust(try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: pair, count: 32)))) }
        func with(_ check: ServerCheck) throws -> DNSPilotSubject {
            let one = try subject()
            return try #require(DNSPilotSubject(profileID: profile, endpoint: one.endpoint, serverCheck: check, servers: one.servers, domains: one.domains))
        }
        func listed(_ check: ServerCheck) throws -> ProfileGateways { try #require(ProfileGateways(endpoints: gateways().endpoints, checks: [check])) }
        let byKey = try subject(), byRules = try with(rules("0a")), others = try with(rules("0b"))
        let forKey = try approval(byKey, listed(.pin(pin))), forRules = try approval(byRules, listed(rules("0a")))
        #expect(forKey.extraDomains(for: byKey) == [] && forKey.extraDomains(for: byRules) == nil)
        #expect(forRules.extraDomains(for: byRules) == [] && forRules.extraDomains(for: byKey) == nil && forRules.extraDomains(for: others) == nil)
        #expect(DNSApproval.parse(try forRules.encoded(), uid: 501, profileID: profile) == forRules)
        #expect(try DNSApproval.Yes(byRules, gateways: listed(.pin(pin)), approvedAt: now) == nil && DNSApproval.Yes(byKey, gateways: listed(rules("0a")), approvedAt: now) == nil)
        // A new file with other rules: the earlier yes ends at the next start.
        #expect(try forRules.narrowed(to: listed(rules("0b"))).yeses.isEmpty && forRules.narrowed(to: listed(rules("0a"))) == forRules)
        #expect(byKey.canonicalBytes != byRules.canonicalBytes && byRules.canonicalBytes != others.canonicalBytes)
        // A list with both kinds is no record.
        var root = try #require(try JSONSerialization.jsonObject(with: forRules.encoded()) as? [String: Any])
        var first = try #require((root["yeses"] as? [[String: Any]])?.first)
        first["keys"] = [try rules("0a").rawValue, pin.rawValue]
        root["yeses"] = [first]
        #expect(DNSApproval.parse(try JSONSerialization.data(withJSONObject: root), uid: 501, profileID: profile) == nil)
    }

    @Test("a record names no root, no other profile and no name that nobody asked for")
    func bounds() throws {
        let one = try subject(), both = try gateways()
        #expect(DNSApproval(uid: 501, profileID: profile, decidedAt: now, decision: .approved([try yes(one)])) != nil)
        #expect(DNSApproval(uid: 0, profileID: profile, decidedAt: now, decision: .takenBack) == nil)
        #expect(DNSApproval(uid: 501, profileID: profile, decidedAt: 0, decision: .takenBack) == nil)
        #expect(DNSApproval.Yes(one, gateways: both, approvedAt: now) != nil && DNSApproval.Yes(one, gateways: both, approvedAt: 0) == nil)
        #expect(try DNSApproval.Yes(subject(extra: ["more.example"]), gateways: both, approvedAt: now) == nil)
        // A connection that is not one of the servers and keys it is for.
        #expect(try DNSApproval.Yes(one, gateways: gateways(["backup.example.com"]), approvedAt: now) == nil)
        #expect(try DNSApproval.Yes(one, gateways: gateways(keys: [otherPin]), approvedAt: now) == nil)
        // Another profile's connection gets nothing from it.
        #expect(try approval(one).extraDomains(for: subject(otherProfile)) == nil)
    }

    @Test("anything unknown, missing or contradictory is no record")
    func strict() throws {
        func parsed(_ edit: (inout [String: Any]) -> Void) throws -> DNSApproval? {
            var root = try #require(try JSONSerialization.jsonObject(with: approval(subject()).encoded()) as? [String: Any])
            edit(&root)
            return DNSApproval.parse(try JSONSerialization.data(withJSONObject: root), uid: 501, profileID: profile)
        }
        #expect(try parsed { _ in } != nil)
        for key in ["version", "uid", "profileID", "decidedAt", "decision", "yeses"] {
            #expect(try parsed { $0[key] = nil } == nil, "\(key)")
        }
        #expect(try parsed { $0["version"] = 2 } == nil && parsed { $0["more"] = 1 } == nil && parsed { $0["decision"] = "yes" } == nil)
        func inYes(_ edit: (inout [String: Any]) -> Void) throws -> DNSApproval? {
            try parsed { root in
                guard var first = (root["yeses"] as? [[String: Any]])?.first else { return }
                edit(&first)
                root["yeses"] = [first]
            }
        }
        for key in ["approvedAt", "domains", "endpoints", "keys", "profileDomains", "servers", "unlisted"] { #expect(try inYes { $0[key] = nil } == nil, "\(key)") }
        #expect(try inYes { $0["more"] = 1 } == nil && inYes { $0["keys"] = [String]() } == nil && inYes { $0["endpoints"] = [[String: Any]]() } == nil)
        #expect(try inYes { $0["domains"] = ["CORP.example"] } == nil && inYes { $0["endpoints"] = [["host": "VPN.example.com", "port": 443]] } == nil)
        // Two for one list: which one counts would be open.
        #expect(try parsed { root in if let yeses = root["yeses"] as? [Any] { root["yeses"] = yeses + yeses } } == nil)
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

    @Test("one yes holds for every server and key the profile listed, and for no other")
    func allGateways() throws {
        let record = try approval(subject(), gateways())
        #expect(try record.extraDomains(for: subject(host: "backup.example.com")) == [])
        #expect(try record.extraDomains(for: subject(host: "new.example.com")) == nil)
        // Another list at the second server is not covered by it.
        #expect(try record.extraDomains(for: subject(host: "backup.example.com", server: "198.51.100.61")) == nil)
        #expect(try approval(subject(), gateways(keys: [otherPin, pin])).extraDomains(for: subject()) == [])
        // Only names of the user, and none of them approved: it covers nothing.
        let own = try yes(subject(domains: [], own: ["added.example"]))
        #expect(try own.covers(subject(domains: [], own: ["added.example", "new.example"])) && !own.covers(subject(domains: [], own: ["new.example"])))
    }

    @Test("yeses to different lists stay side by side; a new one for the same list replaces it with its own servers")
    func sideBySide() throws {
        let first = try subject(), second = try subject(host: "backup.example.com", domains: ["lab.example"]), both = try gateways()
        let one = try approval(first, both), two = try #require(one.adding(yes(second, both, at: now + 5)))
        #expect(two.yeses.map(\.approvedAt) == [now + 5, now] && two.decidedAt == now + 5)
        #expect(two.extraDomains(for: first) == [] && two.extraDomains(for: second) == [])
        #expect(DNSApproval.parse(try two.encoded(), uid: 501, profileID: profile) == two)
        let alone = try gateways(["vpn.example.com"]), again = try #require(two.adding(yes(first, alone, at: now + 9)))
        #expect(again.yeses.map(\.gateways) == [alone, both])
        #expect(try again.extraDomains(for: subject(host: "backup.example.com")) == nil && again.extraDomains(for: second) == [])
    }

    @Test("a yes for an unlisted port stands beside the one for the listed servers, and goes when the profile drops its host or key or lists the port")
    func unlistedPort() throws {
        let one = try subject(), port = try VPNEndpoint(host: "vpn.example.com", port: 4443), both = try gateways()
        let there = try #require(DNSPilotSubject(profileID: profile, endpoint: port, serverPin: pin, servers: one.servers, domains: one.domains))
        let alone = try #require(ProfileGateways(endpoints: [port], keys: [pin]))
        let unlisted = try #require(DNSApproval.Yes(there, gateways: alone, isUnlisted: true, approvedAt: now + 1))
        #expect(DNSApproval.Yes(one, gateways: both, isUnlisted: true, approvedAt: now) == nil)
        let record = try #require(approval(one, both).adding(unlisted))
        #expect(record.yeses.count == 2 && record.extraDomains(for: one) == [] && record.extraDomains(for: there) == [])
        #expect(DNSApproval.parse(try record.encoded(), uid: 501, profileID: profile) == record)
        #expect(record.narrowed(to: both) == record && record.adding(unlisted)?.yeses.count == 2)
        #expect(try record.adding(yes(one, both, at: now + 2))?.yeses.map(\.isUnlisted) == [false, true])
        #expect(try record.narrowed(to: gateways(["backup.example.com"])).yeses.map(\.isUnlisted) == [false])
        #expect(try record.narrowed(to: gateways(keys: [otherPin])).yeses.isEmpty)
        let listed = try #require(ProfileGateways(endpoints: both.endpoints + [port], keys: [pin]))
        #expect(record.narrowed(to: listed).yeses.map(\.isUnlisted) == [false] && record.narrowed(to: listed).extraDomains(for: there) == nil)
    }

    @Test("there is room for eight lists; a ninth is refused and none is dropped")
    func full() throws {
        var record = try #require(DNSApproval(uid: 501, profileID: profile, decidedAt: now, decision: .approved([])))
        for index in 1...DNSApproval.maximumYeses {
            let next = try subject(domains: ["d\(index).example"])
            record = try #require(record.adding(yes(next)))
        }
        let ninth = try subject(domains: ["d9.example"]), known = try subject(domains: ["d3.example"])
        #expect(try record.adding(yes(ninth)) == nil)
        #expect(try record.adding(yes(known))?.yeses.count == DNSApproval.maximumYeses)
        // Long names use it up earlier.
        let label = String(repeating: "a", count: 63)
        func long(_ first: String) throws -> DNSPilotSubject {
            try subject(domains: (10..<74).map { "\(first)\($0)\(String(repeating: "c", count: 59)).\(label).\(label).\(String(repeating: "e", count: 54)).test" })
        }
        let one = try long("x"), two = try long("y")
        #expect(try approval(one).encoded().count < DNSApproval.maximumBytes && approval(one).adding(yes(two)) == nil)
    }

    @Test("the app can read every record that a yes can lead to, beside the longest request that waits", arguments: [false, true])
    func answerFits(longNames: Bool) throws {
        // As long and as many as a profile and its gateway can have them.
        let label = String(repeating: "a", count: 63)
        let hosts = (10..<26).map { "h\($0)\(String(repeating: "c", count: 60)).\(String(repeating: "e", count: 11)).test" }
        let keys = try ["A", "B", "C", "D"].map { try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: $0, count: 42) + "A=")) }
        let most = try gateways(hosts, keys: keys)
        func asked(_ list: Int, long: Bool, names count: Int = 64) throws -> DNSPilotSubject {
            let names = try (10..<10 + count).map { index in
                let name = long ? "x\(list)\(index)\(String(repeating: "c", count: 59)).\(label).\(label).\(String(repeating: "e", count: 53)).test" : "n\(list)-\(index).test"
                return try #require(DNSDomain(rawValue: name))
            }
            let servers = try ["198.51.100.201", "198.51.100.202", "198.51.100.203"].map { try #require(IPAddressLiteral(rawValue: $0)) }
            return try #require(DNSPilotSubject(profileID: profile, endpoint: most.endpoints[0], serverPin: keys[0], servers: servers,
                                                domains: Array(names[..<32]), profileDomains: Array(names[32...])))
        }
        func waiting(_ subject: DNSPilotSubject) throws -> WaitingDNSProposal {
            try #require(WaitingDNSProposal(subject: subject, gateways: most, isUnlisted: false, uid: 501, leaseID: LeaseID(), attemptID: AttemptID(),
                                            isAnswered: false, at: .now))
        }
        func reads(_ approvals: DNSApprovals) throws -> Bool {
            let next = try waiting(asked(9, long: true))
            let result = DNSApprovalResult(
                approvals: approvals.shown(profileID: profile, uid: 501, wanted: next.subject),
                proposal: .init(digest: next.digest, names: try #require(next.subject.wireNames), gateways: most, reason: approvals.reason(for: next.subject), inUse: false))
            let frame = WireEnvelopeCodec.encodeResponseFrame(requestID: RequestID(), protocolVersion: PrivilegedIPCWireContract.routeSliceProtocolVersion,
                                                              operation: .dnsApproval, body: .success(PayloadEncoders.dnsApprovalResultPayload(result)))
            guard case .success(let value)? = try? WireEnvelopeCodec.decodeResponseFrame(frame).body else { return false }
            return try ResultPayloadDecoders.decodeDNSApproval(value) == result
        }

        var approvals = DNSApprovals(grant: .absent), kept = 0
        for list in 1...DNSApproval.maximumYeses {
            let next = try approvals.adding(waiting(asked(list, long: longNames && list == 1)), profileID: profile, at: now + Int64(list))
            guard let approval = next.approval else {
                // Said as what it is, and nothing is dropped for it.
                #expect(next.isFull)
                break
            }
            approvals.user = .decided(approval)
            kept += 1
            #expect(approval.yeses.count == kept)
            #expect(try reads(approvals), "\(kept) lists")
        }
        #expect(kept == 6)
        if !longNames, case .decided(let six) = approvals.user {
            // Up to the last value: six full lists have 774, this one 106.
            #expect(try six.adding(yes(asked(7, long: false, names: 42), most, at: now + 7)) == nil)
            let full = try #require(try six.adding(yes(asked(7, long: false, names: 41), most, at: now + 7)))
            #expect(full.yeses.count == 7)
            #expect(try reads(DNSApprovals(user: .decided(full), grant: .absent)))
        }
        // A record with more, from before this limit, still counts.
        let yeses = try (1...DNSApproval.maximumYeses).map { try yes(asked($0, long: false), most) }
        let earlier = try #require(DNSApproval(uid: 501, profileID: profile, decidedAt: now, decision: .approved(yeses)))
        #expect(DNSApproval.parse(try earlier.encoded(), uid: 501, profileID: profile) == earlier)
        #expect(try earlier.extraDomains(for: asked(8, long: false)) != nil)
    }

    @Test("a server or key that the profile no longer lists is taken out for good; nothing is ever added")
    func narrowed() throws {
        let record = try approval(subject(), gateways(keys: [pin, otherPin])), without = record.narrowed(to: try gateways(["vpn.example.com", "new.example.com"]))
        #expect(without.yeses.map(\.gateways) == [try gateways(["vpn.example.com"])])
        #expect(without.narrowed(to: try gateways(keys: [pin, otherPin])) == without)
        #expect(record.narrowed(to: try gateways(["new.example.com", "backup.example.com", "vpn.example.com"], keys: [otherPin, pin])) == record)
        // Nothing is left: still the user's own decision, so no grant counts.
        let empty = record.narrowed(to: try gateways(["new.example.com"]))
        let bytes = try empty.encoded()
        #expect(empty.decision == .approved([]) && DNSApproval.parse(bytes, uid: 501, profileID: profile) == empty)
        let taken = try #require(DNSApproval(uid: 501, profileID: profile, decidedAt: now, decision: .takenBack))
        #expect(taken.narrowed(to: try gateways()) == taken)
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
        #expect(try opened.store.writeApproval(approval(subject(otherProfile))) == .full)
        #expect(opened.store.writeApproval(record) == .saved)
        // Another user has room of their own.
        #expect(try opened.store.writeApproval(approval(uid: 502, subject())) == .saved)
        // No decision to take back is dropped, and one that a grant names still fits.
        let third = try #require(ProfileID(rawValue: "00000000-0000-4000-8000-0000000000c3"))
        func retake(_ id: ProfileID, _ grant: LeaseStore.GrantConcern) -> LeaseStore.TakingBack { opened.store.takeBackApproval(uid: 501, profileID: id, now: now, grant: grant) }
        #expect(retake(profile, .none) == .takenBack && retake(third, .unknown) == .notSaved && retake(third, .named) == .takenBack)
        #expect(try opened.store.writeApproval(approval(subject(otherProfile))) == .full)
        #expect(opened.read()?.decision == .takenBack && opened.read(third)?.decision == .takenBack)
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
        #expect(try opened.store.writeApproval(approval(subject())) == .saved && opened.read() == approval(subject()))
    }
}
