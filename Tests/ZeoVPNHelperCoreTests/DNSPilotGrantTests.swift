#if ZEOVPN_ROUTE_SLICE
import FixtureDNSRecord
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The DNS pilot grant. Synthetic documentation values only.

private let now: Int64 = 1_800_000_000
private let instant = ContinuousClock.now
private let grantID = UUID(uuidString: "0000feed-0000-4000-8000-0000000000d3")!
private let profile = ProfileID(rawValue: "6f9619ff-8b86-4011-b42d-00c04fc964ff")!
private let otherProfile = ProfileID(rawValue: "6f9619ff-8b86-4011-b42d-00c04fc964fe")!
private let pin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!
private func domain(_ text: String) -> DNSDomain { DNSDomain(rawValue: text)! }
private func ip(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }

private func subject(_ id: ProfileID = profile, host: String = "vpn.example.com", servers: [String] = ["198.51.100.53", "198.51.100.61"],
                     domains: [String] = ["corp.example", "lab.example"]) throws -> DNSPilotSubject {
    try #require(DNSPilotSubject(profileID: id, endpoint: try VPNEndpoint(host: host, port: 443), serverPin: pin,
                                 servers: servers.map(ip), domains: domains.map(domain)))
}

private func grant(uid: UInt32 = 501, id: UUID = grantID, lifetime: Int64 = 600, entries: [DNSPilotSubject]? = nil) throws -> DNSPilotGrant {
    try #require(DNSPilotGrant(id: id, uid: uid, issuedAt: now, expiresAt: now + lifetime, entries: try entries ?? [subject()]))
}

@Suite("DNS pilot grant")
struct DNSPilotGrantTests {
    @Test("a grant for two profiles reads back as written")
    func roundTrip() throws {
        let written = try grant(entries: [subject(), subject(otherProfile, domains: ["other.example"])])
        #expect(try DNSPilotGrant.parse(written.encoded(), now: now + 1) == written)
    }

    @Test("bounds: root, no lifetime, over 30 days, no entry, three entries, a repeated profile")
    func bounds() throws {
        let one = try subject()
        let third = try subject(ProfileID(rawValue: "6f9619ff-8b86-4011-b42d-00c04fc964fd")!)
        let two = try subject(otherProfile)
        func make(uid: UInt32 = 501, lifetime: Int64 = 600, _ entries: [DNSPilotSubject]) -> DNSPilotGrant? {
            DNSPilotGrant(id: grantID, uid: uid, issuedAt: now, expiresAt: now + lifetime, entries: entries)
        }
        #expect(make([one]) != nil && make(lifetime: DNSPilotGrant.maximumLifetimeSeconds, [one, two]) != nil)
        #expect(make(uid: 0, [one]) == nil && make(lifetime: 0, [one]) == nil && make([]) == nil && make([one, one]) == nil)
        #expect(make(lifetime: DNSPilotGrant.maximumLifetimeSeconds + 1, [one]) == nil && make([one, two, third]) == nil)
        #expect(DNSPilotSubject(profileID: profile, endpoint: one.endpoint, serverPin: pin, servers: [ip("2001:db8::53")],
                                domains: [domain("corp.example")]) == nil)
    }

    private func refusal(_ edit: (inout [String: Any]) -> Void, at time: Int64 = now) throws -> DNSPilotGrant.Refusal? {
        var root = try #require(try JSONSerialization.jsonObject(with: grant().encoded()) as? [String: Any])
        edit(&root)
        let data = try JSONSerialization.data(withJSONObject: root)
        do { _ = try DNSPilotGrant.parse(data, now: time); return nil } catch { return error }
    }

    @Test("a strict, bounded record: anything unknown, expired, early or not canonical is refused")
    func parsing() throws {
        #expect(try refusal { _ in } == nil)
        #expect(try refusal { $0["version"] = 2 } == .unsupportedVersion)
        #expect(try refusal { $0["extra"] = 1 } == .malformed)
        #expect(try refusal { $0["uid"] = 0 } == .malformed)
        #expect(try refusal { $0["entries"] = [Any]() } == .invalidEntry)
        #expect(try refusal({ _ in }, at: now + 600) == .expired)
        #expect(try refusal({ _ in }, at: now - 1) == .notYetValid)
        #expect(try refusal { $0["expiresAt"] = now + DNSPilotGrant.maximumLifetimeSeconds + 1 } == .expiryTooFar)
        func entry(_ key: String, _ value: Any) throws -> DNSPilotGrant.Refusal? {
            try refusal { root in
                var entries = root["entries"] as? [[String: Any]] ?? []
                entries[0][key] = value
                root["entries"] = entries
            }
        }
        #expect(try entry("domains", ["Corp.example"]) == .invalidEntry)
        #expect(try entry("domains", ["corp.example", "corp.example"]) == .invalidEntry)
        #expect(try entry("servers", ["198.51.100.0" + "53"]) == .invalidEntry)
        #expect(try entry("unusedPartners", [String]()) == .invalidEntry)
        do {
            _ = try DNSPilotGrant.parse(Data(count: DNSPilotGrant.maximumBytes + 1), now: now)
            Issue.record("oversized record accepted")
        } catch { #expect(error == .tooLarge) }
    }

    @Test("the administrator's grant and its proposal know only pins")
    func onlyPins() throws {
        let one = try subject(), digest = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)))
        let byRules = try #require(DNSPilotSubject(profileID: one.profileID, endpoint: one.endpoint, serverCheck: .openVPNTrust(digest),
                                                   servers: one.servers, domains: one.domains))
        #expect(DNSPilotGrant(id: grantID, uid: 501, issuedAt: now, expiresAt: now + 600, entries: [byRules]) == nil)
        #expect(DNSPilotProposal(uid: 501, proposedAt: now, subject: byRules) == nil && DNSPilotProposal(uid: 501, proposedAt: now, subject: one) != nil)
        #expect(try grant().decision(for: byRules, uid: 501) == .changed)
        // Written by hand, it is refused as a whole.
        #expect(try refusal { root in
            var entries = root["entries"] as? [[String: Any]] ?? []
            entries[0]["serverPin"] = digest.rawValue
            root["entries"] = entries
        } == .invalidEntry)
    }

    @Test("only the granting user's exact connection is authorized; order does not matter")
    func decisions() throws {
        let grant = try grant()
        #expect(grant.decision(for: try subject(servers: ["198.51.100.61", "198.51.100.53"], domains: ["lab.example", "corp.example"]), uid: 501) == .authorized)
        #expect(grant.decision(for: try subject(), uid: 502) == .notGranted)
        #expect(grant.decision(for: try subject(otherProfile), uid: 501) == .notGranted)
        #expect(grant.decision(for: try subject(host: "vpn2.example.com"), uid: 501) == .changed)
        #expect(grant.decision(for: try subject(servers: ["198.51.100.53"]), uid: 501) == .changed)
        #expect(grant.decision(for: try subject(domains: ["corp.example"]), uid: 501) == .changed)
    }

    @Test("added names: read back as written, absent when none, bounded, and authorizing nothing the gateway did not ask for")
    func addedNames() throws {
        let asked = try subject()
        let extended = try #require(asked.adding([domain("extra.example"), domain("two.example")]))
        let plain = try grant().encoded()
        #expect(!String(decoding: plain, as: UTF8.self).contains("extraDomains"))
        let grant = try grant(entries: [extended])
        #expect(try DNSPilotGrant.parse(grant.encoded(), now: now) == grant)
        #expect(grant.decision(for: asked, uid: 501) == .authorized)
        #expect(grant.extraDomains(for: asked, uid: 501)?.map(\.rawValue) == ["extra.example", "two.example"])
        #expect(grant.extraDomains(for: asked, uid: 502) == nil)
        // A gateway that now asks for an added name itself is a new request.
        #expect(grant.decision(for: try subject(domains: ["corp.example", "lab.example", "extra.example"]), uid: 501) == .changed)
        for refused in ["corp.example", "example", "printer.local", "host.localhost", "home.arpa", "in-addr.arpa", "2.0.192.in-addr.arpa",
                        "8.b.d.0.1.0.0.2.ip6.arpa", "e164.arpa"] {
            #expect(asked.adding([domain(refused)]) == nil)
        }
        #expect(asked.adding([domain("extra.example"), domain("extra.example")]) == nil)
        #expect(asked.adding((0..<62).map { domain("n\($0).example") }) != nil && asked.adding((0..<63).map { domain("n\($0).example") }) == nil)
        // A connection's proposal never carries any.
        #expect(DNSPilotProposal(uid: 501, proposedAt: now, subject: extended) == nil)
        for value in [[String](), ["Extra.example"], ["corp.example"], ["local"], ["2.0.192.in-addr.arpa"]] {
            #expect(try refusal { root in
                var entries = root["entries"] as? [[String: Any]] ?? []
                entries[0]["extraDomains"] = value
                root["entries"] = entries
            } == .invalidEntry)
        }
    }

    @Test("names of the profile: approved apart from the gateway's, covered by an added name too, and published only while asked for")
    func profileNames() throws {
        func asking(_ names: [String], domains: [String] = ["corp.example", "lab.example"]) throws -> DNSPilotSubject {
            let base = try subject(domains: domains)
            return try #require(DNSPilotSubject(profileID: base.profileID, endpoint: base.endpoint, serverCheck: base.serverCheck, servers: base.servers,
                                                domains: base.domains, profileDomains: names.map(domain)))
        }
        func names(_ grant: DNSPilotGrant, _ asked: DNSPilotSubject) -> [String]? { grant.extraDomains(for: asked, uid: 501)?.map(\.rawValue) }
        let approved = try grant(entries: [asking(["one.example", "two.example"])])
        #expect(try DNSPilotGrant.parse(approved.encoded(), now: now) == approved)
        #expect(try names(approved, asking(["two.example", "one.example"])) == ["two.example", "one.example"])
        // One taken out of the profile is not published any more, a new one waits for an approval.
        #expect(try names(approved, asking(["two.example"])) == ["two.example"] && names(approved, asking([])) == [])
        #expect(try approved.decision(for: asking(["one.example", "new.example"]), uid: 501) == .changed)
        #expect(try names(approved, asking(["new.example", "one.example"])) == ["one.example"])
        // Neither list stands in for the other, although the names together are the same.
        #expect(try approved.decision(for: asking(["two.example"], domains: ["corp.example", "lab.example", "one.example"]), uid: 501) == .changed)
        #expect(try names(approved, asking(["two.example"], domains: ["corp.example", "lab.example", "one.example"])) == nil)
        #expect(try grant(entries: [asking([], domains: ["corp.example", "one.example"])])
            .decision(for: asking(["one.example"], domains: ["corp.example"]), uid: 501) == .changed)
        // The approval's own names cover the profile's and are published without it.
        let own = try grant(entries: [#require(asking([]).adding([domain("one.example"), domain("two.example")]))])
        #expect(try names(own, asking(["two.example"])) == ["two.example", "one.example"] && names(own, asking([])) == ["one.example", "two.example"])
        // In both lists: once on the wire, and it stays when the profile drops it.
        let both = try grant(entries: [#require(asking(["one.example", "two.example"]).adding([domain("one.example")]))])
        #expect(both.entries[0].allDomains.map(\.rawValue) == ["corp.example", "lab.example", "one.example", "two.example"])
        #expect(try DNSPilotGrant.parse(both.encoded(), now: now) == both)
        #expect(try names(both, asking(["one.example", "two.example"])) == ["one.example", "two.example"] && names(both, asking([])) == ["one.example"])
        // Names of the approval alone are nothing that a connection asks for.
        let base = try subject()
        #expect(DNSPilotSubject(profileID: base.profileID, endpoint: base.endpoint, serverCheck: base.serverCheck, servers: base.servers,
                                domains: [], extraDomains: [domain("one.example")]) == nil)
        // A gateway that names nothing itself.
        #expect(try names(grant(entries: [asking(["one.example"], domains: [])]), asking(["one.example"], domains: [])) == ["one.example"])
        #expect(try names(grant(entries: [asking(["one.example"], domains: [])]), asking(["two.example"], domains: [])) == nil)
        // A connection's proposal carries them, in its own member.
        let proposal = try #require(DNSPilotProposal(uid: 501, proposedAt: now, subject: asking(["one.example"])))
        #expect(try DNSPilotProposal.parse(proposal.encoded()) == proposal)
        for value in [[String](), ["One.example"], ["corp.example"], ["example"], ["one.example", "one.example"]] {
            #expect(try refusal { root in
                var entries = root["entries"] as? [[String: Any]] ?? []
                entries[0]["profileDomains"] = value
                root["entries"] = entries
            } == .invalidEntry)
        }
    }

    @Test("domains overlap when equal or nested on a label boundary")
    func overlap() {
        #expect(DNSDomainOverlap.overlaps(domain("lab.example"), domain("lab.example")))
        #expect(DNSDomainOverlap.overlaps(domain("a.lab.example"), domain("lab.example")))
        #expect(DNSDomainOverlap.overlaps(domain("lab.example"), domain("a.lab.example")))
        #expect(!DNSDomainOverlap.overlaps(domain("mylab.example"), domain("lab.example")))
        #expect(!DNSDomainOverlap.overlaps(domain("a.example"), domain("b.example")))
    }

    @Test("a bound authorization holds only for the same grant, on both clocks, and never from a fixture read")
    func authorization() throws {
        let base = try subject()
        let wanted = DNSAuthorization.Subject(profileID: base.profileID, endpoint: base.endpoint, serverCheck: base.serverCheck,
                                              servers: base.servers, domains: base.domains)
        let grant = try grant()
        #expect(DNSAuthorization.bind(.init(grant: .active(grant)), uid: nil, subject: wanted, now: now, at: instant) == nil)
        #expect(DNSAuthorization.bind(.init(grant: .active(grant)), uid: 502, subject: wanted, now: now, at: instant) == nil)
        #expect(DNSAuthorization.bind(.init(grant: .absent), uid: 501, subject: wanted, now: now, at: instant) == nil)
        let bound = try #require(DNSAuthorization.bind(.init(grant: .active(grant)), uid: 501, subject: wanted, now: now, at: instant))
        #expect(bound.isPilot && bound.unusedPartners.isEmpty && bound.stands(.active(grant), now: now + 1, at: instant))
        #expect(!bound.stands(.active(grant), now: now + 600, at: instant))
        #expect(!bound.stands(.active(grant), now: now, at: instant.advanced(by: .seconds(600))))
        #expect(!bound.stands(.absent, now: now, at: instant) && !bound.holds(FixtureActivationRead.absent, now: now, at: instant))
        // The added names are bound with the grant.
        let added = try #require(base.adding([domain("extra.example")]))
        let extended = try self.replacement(id: grantID, entries: [added])
        let wider = try #require(DNSAuthorization.bind(.init(grant: .active(extended)), uid: 501, subject: wanted, now: now, at: instant))
        #expect(bound.approvedDomains == base.domains && wider.approvedDomains == base.domains + [domain("extra.example")])
        #expect(wider.stands(.active(extended), now: now, at: instant) && !wider.stands(.active(grant), now: now, at: instant))
        #expect(!bound.stands(.active(extended), now: now, at: instant))
        let replacement = try self.replacement()
        #expect(!bound.stands(.active(replacement), now: now, at: instant))
    }

    @Test("a yes in the app: it counts alone, covers what is in place without an end, and never takes a name from the running connection")
    func userDecision() throws {
        let base = try subject(), other = domain("added.example")
        func wanted(_ own: [DNSDomain]) -> DNSAuthorization.Subject {
            .init(profileID: base.profileID, endpoint: base.endpoint, serverCheck: base.serverCheck, servers: base.servers, domains: base.domains, profileDomains: own)
        }
        func approvals(_ decision: DNSApproval.Decision, grant: PilotGrantRead) throws -> DNSApprovals {
            .init(user: .decided(try #require(DNSApproval(uid: 501, profileID: base.profileID, decidedAt: now, decision: decision))), grant: grant)
        }
        func approved(_ own: [DNSDomain]) throws -> DNSApproval.Decision {
            let subject = try #require(wanted(own).pilotSubject)
            let gateways = try #require(ProfileGateways(endpoints: [subject.endpoint], checks: [subject.serverCheck]))
            return .approved([try #require(DNSApproval.Yes(subject, gateways: gateways, approvedAt: now))])
        }
        let grant = PilotGrantRead.active(try grant())
        // Without an end, and only for the user it is for.
        let yes = try approvals(approved([other]), grant: .notArmed)
        let bound = try #require(DNSAuthorization.bind(yes, uid: 501, subject: wanted([other]), now: now, at: instant))
        #expect(bound.isPilot && bound.expiresAt == nil && bound.unapprovedDomains.isEmpty)
        #expect(bound.current(yes, now: .max, at: instant.advanced(by: .seconds(1 << 30))) == bound)
        #expect(DNSAuthorization.bind(yes, uid: nil, subject: wanted([other]), now: now, at: instant) == nil)
        // A grant that would fit does not stand in for it.
        for read in [try approvals(.takenBack, grant: grant), DNSApprovals(user: .unreadable, grant: grant)] {
            #expect(DNSAuthorization.bind(read, uid: 501, subject: wanted([]), now: now, at: instant) == nil)
            #expect(bound.current(read, now: now, at: instant) == nil)
        }
        // Its record gone: nothing stands, also with a grant that fits.
        #expect(bound.current(.init(grant: grant), now: now, at: instant) == nil)
        // It takes over from the grant and its end.
        let earlier = try #require(DNSAuthorization.bind(.init(grant: grant), uid: 501, subject: wanted([]), now: now, at: instant))
        let moved = try #require(earlier.current(try approvals(approved([]), grant: grant), now: now, at: instant))
        #expect(moved.expiresAt == nil && moved.expiryInstant == nil && moved.approvedDomains == earlier.approvedDomains && moved.isPilot)
        #expect(earlier.current(try approvals(approved([]), grant: .absent), now: now + 10_000, at: instant.advanced(by: .seconds(10_000))) == moved)
        // Taking back ends the grant's publication too.
        #expect(earlier.current(try approvals(.takenBack, grant: grant), now: now, at: instant) == nil)
        // The grant had a name of its own that the yes does not have: it
        // stays until the grant ends.
        let wide = PilotGrantRead.active(try replacement(entries: [try #require(base.adding([other]))]))
        let wider = try #require(DNSAuthorization.bind(.init(grant: wide), uid: 501, subject: wanted([]), now: now, at: instant))
        let less = try approvals(approved([]), grant: wide)
        #expect(wider.current(less, now: now, at: instant) == wider)
        #expect(wider.current(less, now: now + 600, at: instant) == nil)
    }

    private func replacement(id: UUID = UUID(), entries: [DNSPilotSubject]? = nil) throws -> DNSPilotGrant { try grant(id: id, entries: entries) }
}

private extension DNSAuthorization {
    func stands(_ grant: PilotGrantRead, now: Int64, at instant: ContinuousClock.Instant) -> Bool {
        current(DNSApprovals(grant: grant), now: now, at: instant) == self
    }
}
#endif
