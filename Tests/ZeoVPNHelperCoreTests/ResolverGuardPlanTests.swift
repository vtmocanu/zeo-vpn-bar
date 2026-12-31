import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore
import FixtureDNSRecord

private func ip(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func net(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }

private func row(_ prefix: String, via hop: String? = nil, interface: UInt32 = 4) -> KernelRoute {
    KernelRoute(prefix: net(prefix), gateway: hop.map { .address(ip($0), scope: 0) } ?? .link(index: interface),
                interfaceIndex: interface, flags: UInt32(RTF_UP | (hop == nil ? 0 : RTF_GATEWAY)))
}

private func facts(declared: [String] = ["192.0.2.52"], localNetworks: [String] = ["198.51.100.0/24"], otherNetworks: [String] = [],
                   localAddresses: [String] = ["198.51.100.10"], gateway: String? = "198.51.100.1",
                   systemResolvers: [String] = ["198.51.100.1"], protected: [String] = ["203.0.113.9"],
                   tunnelHosts: [String] = ["203.0.113.77"], otherServers: [String] = [], otherGuards: [String] = [],
                   routes: [KernelRoute]? = [row("0.0.0.0/0", via: "198.51.100.1"), row("192.0.2.53/32", interface: 300)])
    -> ResolverGuardPlan.Facts {
    .init(declaredUnused: Set(declared.map(ip)), localNetworks: localNetworks.map(net), attachedSubnets: (localNetworks + otherNetworks).map(net), localAddresses: localAddresses.map(ip),
          gateway: gateway.map(ip), systemResolvers: systemResolvers.map(ip), protectedAddresses: protected.map(ip),
          helperTunnelHosts: tunnelHosts.map(ip), otherLeaseServers: otherServers.map(ip), otherLeaseGuards: otherGuards.map(net),
          kernelRoutes: routes)
}

@Suite("Resolver guard plan")
struct ResolverGuardPlanTests {
    let server = ip("192.0.2.53")

    @Test("a server whose declared partner is unused gets its /31 on the loopback")
    func admitted() {
        let outcome = ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: facts())
        #expect(outcome == .ready([GuardRoute(prefix: net("192.0.2.52/31"), loopbackIndex: 1)!]))
        // The even address works the same way, its partner being odd.
        let even = ResolverGuardPlan.make(servers: [ip("192.0.2.52")], loopbackIndex: 1,
                                         facts: facts(declared: ["192.0.2.53"], routes: [row("192.0.2.52/32", interface: 300)]))
        #expect(even == .ready([GuardRoute(prefix: net("192.0.2.52/31"), loopbackIndex: 1)!]))
    }

    @Test("covering routes and the server's own tunnel host route are not use of the partner")
    func coveringRoutesAreNotUse() {
        let routes = [row("0.0.0.0/0", via: "198.51.100.1"), row("192.0.2.0/24", interface: 300), row("192.0.2.53/32", interface: 300)]
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: facts(routes: routes))
            == .ready([GuardRoute(prefix: net("192.0.2.52/31"), loopbackIndex: 1)!]))
    }

    @Test("without the activation declaring the partner unused, publication is held", arguments: [[], ["192.0.2.54"]])
    func undeclaredPartner(_ declared: [String]) {
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: facts(declared: declared))
            == .held(.skipped([.init(server: server, reason: .partnerNotDeclared)])))
    }

    @Test("any fact showing the partner in use holds publication even when it is declared unused", arguments: [
        facts(localAddresses: ["192.0.2.52"]),
        facts(localNetworks: ["192.0.2.48/29"]),
        facts(otherNetworks: ["192.0.0.0/8"]),
        facts(gateway: "192.0.2.52"),
        facts(systemResolvers: ["192.0.2.52"]),
        facts(protected: ["192.0.2.52"]),
        facts(tunnelHosts: ["192.0.2.52"]),
        facts(otherServers: ["192.0.2.52"]),
        facts(routes: [row("192.0.2.52/32", interface: 4)]),
        facts(routes: [row("192.0.2.52/31", interface: 4)]),
        facts(routes: [row("203.0.113.0/24", via: "192.0.2.52")]),
    ])
    func partnerInUse(_ facts: ResolverGuardPlan.Facts) {
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: facts)
            == .held(.skipped([.init(server: server, reason: .partnerInUse)])))
    }

    // MARK: Partners the attempt's own tunnel carries

    private static let net24 = RouteRequest(prefix: net("192.0.2.0/24"), gateway: .link(index: 300), interfaceIndex: 300, scoped: false)
    private static let partnerPin = RouteRequest(prefix: net("192.0.2.52/32"), gateway: .link(index: 300), interfaceIndex: 300, scoped: false)
    private static let carried = [row("0.0.0.0/0", via: "198.51.100.1"), row("192.0.2.0/24", interface: 300)]

    private func plan(routes: [KernelRoute] = carried, tunnelRoutes: [RouteRequest] = [net24], installedPins: [RouteRequest] = [],
                      capacity: Int = 2, _ change: (ResolverGuardPlan.Facts) -> ResolverGuardPlan.Facts = { $0 }) -> ResolverGuardPlan.Outcome {
        var given = change(facts(declared: [], routes: routes))
        given.carrier = .init(tunnelIndex: 300, tunnelRoutes: tunnelRoutes, installedPins: installedPins, remainingCapacity: capacity)
        return ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: given)
    }

    @Test("an undeclared partner the attempt's own tunnel route carries is pinned to that tunnel")
    func carriedPartnerIsPinned() {
        let ready = ResolverGuardPlan.Outcome.ready([GuardRoute(prefix: net("192.0.2.52/31"), loopbackIndex: 1)!], partnerPins: [Self.partnerPin])
        #expect(plan() == ready)
        // The same answer once the pin stands: the recheck before publishing.
        let standing = Self.carried + [row("192.0.2.53/32", interface: 300), row("192.0.2.52/32", interface: 300)]
        #expect(plan(routes: standing, installedPins: [Self.partnerPin]) == ready)
        #expect(plan(routes: standing) == .held(.skipped([.init(server: server, reason: .partnerRoutedElsewhere)])))
        // A host row the kernel cloned from the tunnel route is that route in use.
        let cloned = KernelRoute(prefix: net("192.0.2.52/32"), gateway: .link(index: 300), interfaceIndex: 300,
                                 flags: UInt32(RTF_UP | RTF_HOST | RTF_WASCLONED))
        #expect(plan(routes: Self.carried + [cloned]) == ready)
    }

    private static let elsewhere: [[KernelRoute]] = {
        let byDefault = row("0.0.0.0/0", via: "198.51.100.1")
        var cases: [[KernelRoute]] = [[byDefault]]
        // On another tunnel, or on this one behind a next hop, down or rejecting.
        cases.append([byDefault, row("192.0.2.0/24", interface: 301)])
        cases.append([byDefault, row("192.0.2.0/24", via: "203.0.113.77", interface: 300)])
        for flags in [0, UInt32(RTF_UP | RTF_REJECT)] {
            cases.append([KernelRoute(prefix: net("192.0.2.0/24"), gateway: .link(index: 300), interfaceIndex: 300, flags: flags)])
        }
        // Beside this attempt's route: a longer foreign route, a tie, the
        // partner's key, the guard's key, a next hop at the partner, and a
        // tunnel prefix this attempt did not install.
        let beside: [KernelRoute] = [
            row("192.0.2.48/28", via: "198.51.100.7"), row("192.0.2.0/24", via: "198.51.100.7"),
            row("192.0.2.52/32", via: "198.51.100.7"), row("192.0.2.52/31", interface: 4),
            row("203.0.113.0/24", via: "192.0.2.52"), row("192.0.2.32/27", interface: 300),
        ]
        for route in beside { cases.append(carried + [route]) }
        return cases
    }()

    @Test("a partner another path carries, or no tunnel route of this attempt, is never overridden", arguments: elsewhere)
    func partnerRoutedElsewhere(_ routes: [KernelRoute]) {
        #expect(plan(routes: routes) == .held(.skipped([.init(server: server, reason: .partnerRoutedElsewhere)])))
    }

    private static let roles: [ResolverGuardPlan.Facts] = {
        let partner = "192.0.2.52"
        return [
            facts(declared: [], localAddresses: [partner], routes: carried),
            facts(declared: [], localNetworks: ["192.0.2.48/29"], routes: carried),
            facts(declared: [], gateway: partner, routes: carried),
            facts(declared: [], systemResolvers: [partner], routes: carried),
            facts(declared: [], protected: [partner], routes: carried),
            facts(declared: [], tunnelHosts: [partner], routes: carried),
            facts(declared: [], otherServers: [partner], routes: carried),
        ]
    }()

    @Test("a carried partner that has another role holds publication", arguments: roles)
    func carriedPartnerWithARole(_ facts: ResolverGuardPlan.Facts) {
        #expect(plan { _ in facts } == .held(.skipped([.init(server: server, reason: .partnerInUse)])))
    }

    @Test("a pin counts against the caps, and a declared partner needs none")
    func pinCapacity() {
        #expect(plan(capacity: 0) == .held(.skipped([.init(server: server, reason: .partnerOverCap)])))
        var declared = facts(routes: Self.carried)
        declared.carrier = .init(tunnelIndex: 300, tunnelRoutes: [Self.net24], remainingCapacity: 0)
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: declared)
            == .ready([GuardRoute(prefix: net("192.0.2.52/31"), loopbackIndex: 1)!]))
    }

    @Test("a /31 another lease already guards is not taken again")
    func heldElsewhere() {
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: facts(otherGuards: ["192.0.2.52/31"]))
            == .held(.skipped([.init(server: server, reason: .guardHeldElsewhere)])))
    }

    @Test("two servers sharing a /31 are each other's partner: neither is admitted")
    func sharedPrefix() {
        let pair = [ip("192.0.2.52"), server]
        #expect(ResolverGuardPlan.make(servers: pair, loopbackIndex: 1, facts: facts(declared: ["192.0.2.52", "192.0.2.53"]))
            == .held(.skipped(pair.map { .init(server: $0, reason: .sharedPrefix) })))
    }

    @Test("one skipped server holds the whole attempt, never a partial set")
    func oneSkipHoldsAll() {
        let other = ip("192.0.2.61")
        #expect(ResolverGuardPlan.make(servers: [server, other], loopbackIndex: 1, facts: facts())
            == .held(.skipped([.init(server: other, reason: .partnerNotDeclared)])))
        let both = facts(declared: ["192.0.2.52", "192.0.2.60"])
        #expect(ResolverGuardPlan.make(servers: [server, other], loopbackIndex: 1, facts: both)
            == .ready([GuardRoute(prefix: net("192.0.2.52/31"), loopbackIndex: 1)!, GuardRoute(prefix: net("192.0.2.60/31"), loopbackIndex: 1)!]))
    }

    @Test("an IPv6 server holds publication")
    func ipv6() {
        let v6 = ip("2001:db8::53")
        #expect(ResolverGuardPlan.make(servers: [v6], loopbackIndex: 1, facts: facts())
            == .held(.skipped([.init(server: v6, reason: .notIPv4)])))
    }

    @Test("bounds: no servers, too many or repeated, an unusable loopback, an incomplete table")
    func bounds() {
        let four = ["192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.7"].map(ip)
        #expect(ResolverGuardPlan.make(servers: [], loopbackIndex: 1, facts: facts()) == .held(.noServers))
        #expect(ResolverGuardPlan.make(servers: four, loopbackIndex: 1, facts: facts()) == .held(.tooManyServers))
        #expect(ResolverGuardPlan.make(servers: [server, server], loopbackIndex: 1, facts: facts()) == .held(.tooManyServers))
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 0, facts: facts()) == .held(.loopbackUnusable))
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 65_536, facts: facts()) == .held(.loopbackUnusable))
        #expect(ResolverGuardPlan.make(servers: [server], loopbackIndex: 1, facts: facts(routes: nil)) == .held(.tableIncomplete))
    }
}

// MARK: - Fixture activation

private let profile = "6f9619ff-8b86-4011-b42d-00c04fc964ff"
private let pin = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let now: Int64 = 1_800_000_000

private let runID = "0000feed-0000-4000-8000-0000000000d2"

private func ownerJSON(runID: String = runID, pid: String = "4242", seconds: String = "1700000000", micros: String = "7",
                       extra: String = "") -> String {
    "{\"runID\":\"\(runID)\",\"pid\":\(pid),\"startSeconds\":\(seconds),\"startMicroseconds\":\(micros)\(extra)}"
}

private func record(version: Int = 2, expiresAt: Int64 = now + 600, entries: [String]? = nil, owner: String? = ownerJSON()) -> Data {
    let body = entries ?? [entry()]
    let ownerMember = owner.map { "\"owner\":\($0)," } ?? ""
    return Data("{\"version\":\(version),\"expiresAt\":\(expiresAt),\(ownerMember)\"entries\":[\(body.joined(separator: ","))]}".utf8)
}

private func entry(profileID: String = profile, host: String = "gateway-a.test", port: Int = 8443, serverPin: String = pin,
                   servers: [String] = ["192.0.2.53"], domains: [String] = ["corp.test"], partners: [String] = ["192.0.2.52"],
                   extra: String = "") -> String {
    func list(_ items: [String]) -> String { "[" + items.map { "\"\($0)\"" }.joined(separator: ",") + "]" }
    return "{\"profileID\":\"\(profileID)\",\"endpoint\":{\"host\":\"\(host)\",\"port\":\(port)},\"serverPin\":\"\(serverPin)\","
        + "\"servers\":\(list(servers)),\"domains\":\(list(domains)),\"unusedPartners\":\(list(partners))\(extra)}"
}

@Suite("Fixture DNS activation")
struct FixtureDNSActivationTests {
    @Test("the shared record module's caps and partner rule are the helper's")
    func sharedRules() throws {
        #expect(FixtureDNSActivation.maximumServersPerEntry == LeaseJournalSnapshot.maximumGuardsPerEngine)
        for text in ["192.0.2.52", "192.0.2.53", "198.51.100.0", "203.0.113.255"] {
            let address = try #require(IPAddressLiteral(rawValue: text))
            #expect(FixtureDNSActivation.partner(of: address) == ResolverGuardPlan.partner(of: address))
            #expect(FixtureDNSActivation.partner(of: address).flatMap(FixtureDNSActivation.partner(of:)) == address)
        }
        #expect(FixtureDNSActivation.partner(of: try #require(IPAddressLiteral(rawValue: "2001:db8::53"))) == nil)
    }

    private func parsed(_ data: Data = record()) throws -> FixtureDNSActivation {
        try FixtureDNSActivation.parse(data, now: now)
    }

    private func refusal(_ data: Data, at time: Int64 = now) -> FixtureDNSActivation.Refusal? {
        do { _ = try FixtureDNSActivation.parse(data, now: time); return nil } catch { return error }
    }

    @Test("a valid record parses and authorizes exactly its own tuple")
    func authorizesExactTuple() throws {
        let activation = try parsed(record(entries: [entry(servers: ["192.0.2.53", "192.0.2.61"], domains: ["corp.test", "lab.test"],
                                                            partners: ["192.0.2.52", "192.0.2.60"])]))
        let endpoint = try VPNEndpoint(host: "gateway-a.test", port: 8443)
        let servers = [ip("192.0.2.61"), ip("192.0.2.53")]
        let domains = [DNSDomain(rawValue: "lab.test")!, DNSDomain(rawValue: "corp.test")!]
        let match = activation.authorizing(profileID: ProfileID(rawValue: profile)!, endpoint: endpoint, matchedPin: ServerPin(rawValue: pin)!,
                                           servers: servers, domains: domains, now: now)
        #expect(match?.unusedPartners == [ip("192.0.2.52"), ip("192.0.2.60")])
    }

    @Test("two consistent entries for different profiles parse and each authorizes only its own tuple")
    func twoEntries() throws {
        let second = "7f9619ff-8b86-4011-b42d-00c04fc964ff"
        let activation = try parsed(record(entries: [entry(), entry(profileID: second, host: "gateway-b.test", servers: ["192.0.2.61"],
                                                                     domains: ["lab.test"], partners: ["192.0.2.60"])]))
        let match = activation.authorizing(profileID: ProfileID(rawValue: second)!, endpoint: try VPNEndpoint(host: "gateway-b.test", port: 8443),
                                           matchedPin: ServerPin(rawValue: pin)!, servers: [ip("192.0.2.61")],
                                           domains: [DNSDomain(rawValue: "lab.test")!], now: now)
        #expect(match?.unusedPartners == [ip("192.0.2.60")])
        #expect(activation.authorizing(profileID: ProfileID(rawValue: second)!, endpoint: try VPNEndpoint(host: "gateway-a.test", port: 8443),
                                       matchedPin: ServerPin(rawValue: pin)!, servers: [ip("192.0.2.53")],
                                       domains: [DNSDomain(rawValue: "corp.test")!], now: now) == nil)
    }

    @Test("near misses authorize nothing")
    func nearMisses() throws {
        let activation = try parsed()
        let profileID = ProfileID(rawValue: profile)!
        let endpoint = try VPNEndpoint(host: "gateway-a.test", port: 8443)
        let matched = ServerPin(rawValue: pin)!
        let servers = [ip("192.0.2.53")]
        let domains = [DNSDomain(rawValue: "corp.test")!]
        func check(_ p: ProfileID? = nil, _ e: VPNEndpoint? = nil, _ k: ServerPin? = nil, _ s: [IPAddressLiteral]? = nil,
                   _ d: [DNSDomain]? = nil, at time: Int64 = now) -> Bool {
            activation.authorizing(profileID: p ?? profileID, endpoint: e ?? endpoint, matchedPin: k ?? matched, servers: s ?? servers,
                                   domains: d ?? domains, now: time) != nil
        }
        #expect(check())
        #expect(!check(ProfileID()))
        #expect(!check(nil, try VPNEndpoint(host: "gateway-b.test", port: 8443)))
        #expect(!check(nil, try VPNEndpoint(host: "gateway-a.test", port: 443)))
        #expect(!check(nil, nil, ServerPin(rawValue: "pin-sha256:" + String(repeating: "Q", count: 43) + "=")!))
        #expect(!check(nil, nil, nil, []))
        #expect(!check(nil, nil, nil, servers + [ip("192.0.2.61")]))
        #expect(!check(nil, nil, nil, servers + servers))
        #expect(!check(nil, nil, nil, nil, domains + [DNSDomain(rawValue: "lab.test")!]))
        #expect(!check(nil, nil, nil, nil, []))
        #expect(!check(at: now + 600))
    }

    @Test("format, version and lifetime refusals")
    func recordRefusals() {
        #expect(refusal(Data(repeating: 0x20, count: FixtureDNSActivation.maximumBytes + 1)) == .tooLarge)
        #expect(refusal(Data("[]".utf8)) == .malformed)
        #expect(refusal(Data("{\"version\":2,\"version\":2,\"expiresAt\":1,\"owner\":\(ownerJSON()),\"entries\":[]}".utf8)) == .malformed)
        #expect(refusal(Data("{\"version\":2,\"expiresAt\":\(now + 600),\"owner\":\(ownerJSON()),\"entries\":[\(entry())],\"extra\":1}".utf8)) == .malformed)
        #expect(refusal(Data("{\"version\":2,\"owner\":\(ownerJSON()),\"entries\":[\(entry())]}".utf8)) == .malformed)
        // v1 (no owner) and any later version are unsupported.
        #expect(refusal(record(version: 1, owner: nil)) == .unsupportedVersion)
        #expect(refusal(record(version: 1)) == .unsupportedVersion)
        #expect(refusal(record(version: 3)) == .unsupportedVersion)
        #expect(refusal(record(expiresAt: now)) == .expired)
        #expect(refusal(record(), at: now + 600) == .expired)
        #expect(refusal(record(expiresAt: now + FixtureDNSActivation.maximumLifetimeSeconds + 1)) == .expiryTooFar)
        #expect(refusal(record(expiresAt: now + FixtureDNSActivation.maximumLifetimeSeconds)) == nil)
    }

    @Test("without the clock, every other check still applies; an invalid expired record is invalid, not expired")
    func ignoringClock() throws {
        let expired = record(expiresAt: now - 1)
        #expect(refusal(expired) == .expired)
        let clockless = try FixtureDNSActivation.parseIgnoringClock(expired)
        #expect(clockless.expiresAt == now - 1 && clockless.entries.count == 1 && clockless.owner.pid == 4242)
        #expect(try FixtureDNSActivation.parseIgnoringClock(record(expiresAt: now + 10 * 86_400)).expiresAt == now + 10 * 86_400)
        let invalidExpired = record(expiresAt: now - 1, entries: [entry(partners: ["192.0.2.53"])])
        #expect(refusal(invalidExpired) == .expired)
        #expect(throws: FixtureDNSActivation.Refusal.invalidEntry) { try FixtureDNSActivation.parseIgnoringClock(invalidExpired) }
        #expect(throws: FixtureDNSActivation.Refusal.malformed) {
            try FixtureDNSActivation.parseIgnoringClock(record(expiresAt: now - 1, owner: nil))
        }
        #expect(throws: FixtureDNSActivation.Refusal.unsupportedVersion) { try FixtureDNSActivation.parseIgnoringClock(record(version: 3)) }
    }

    @Test("the owner is required, exact and bounded")
    func ownerFields() throws {
        let owner = try parsed().owner
        #expect(owner == .init(runID: UUID(uuidString: runID)!, pid: 4242, startSeconds: 1_700_000_000, startMicroseconds: 7))
        #expect(try parsed(record(owner: ownerJSON(pid: "2147483647", seconds: "1", micros: "999999"))).owner.startMicroseconds == 999_999)
        #expect(try parsed(record(owner: ownerJSON(micros: "0"))).owner.startMicroseconds == 0)
        let refused = [
            record(owner: nil), record(owner: "{}"), record(owner: "null"), record(owner: ownerJSON(extra: ",\"note\":1")),
            record(owner: ownerJSON(runID: "0000FEED-0000-4000-8000-0000000000D2")), record(owner: ownerJSON(runID: "run")),
            record(owner: ownerJSON(pid: "0")), record(owner: ownerJSON(pid: "-1")), record(owner: ownerJSON(pid: "2147483648")),
            record(owner: ownerJSON(seconds: "0")), record(owner: ownerJSON(micros: "1000000")), record(owner: ownerJSON(micros: "-1")),
            record(owner: ownerJSON(pid: "\"4242\"")),
        ]
        for data in refused { #expect(refusal(data) == .malformed, "\(String(decoding: data, as: UTF8.self))") }
    }

    @Test("entry refusals", arguments: [
        [String](),
        [entry(), entry(servers: ["192.0.2.61"], partners: ["192.0.2.60"]), entry(servers: ["192.0.2.71"], partners: ["192.0.2.70"])],
        [entry(), entry()],
        [entry(), entry(profileID: "7f9619ff-8b86-4011-b42d-00c04fc964ff")],
        [entry(extra: ",\"note\":\"x\"")],
        [entry(profileID: "6F9619FF-8B86-4011-B42D-00C04FC964FF")],
        [entry(host: "Gateway-A.test")],
        [entry(port: 0)],
        [entry(serverPin: "pin-sha256:AAAA")],
        [entry(servers: [])],
        [entry(servers: ["192.0.2.053"])],
        [entry(servers: ["2001:db8::53"], partners: [])],
        [entry(servers: ["192.0.2.53", "192.0.2.53"], partners: ["192.0.2.52"])],
        [entry(servers: ["192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.7"], partners: ["192.0.2.0", "192.0.2.2", "192.0.2.4", "192.0.2.6"])],
        [entry(servers: ["192.0.2.52", "192.0.2.53"], partners: ["192.0.2.53", "192.0.2.52"])],
        [entry(domains: [])],
        [entry(domains: ["corp.example"])],
        [entry(domains: ["test"])],
        [entry(domains: ["Corp.test"])],
        [entry(domains: ["corp.test", "corp.test"])],
        [entry(domains: ["a.test", "b.test", "c.test", "d.test", "e.test"])],
        [entry(partners: [])],
        [entry(partners: ["192.0.2.54"])],
        [entry(partners: ["192.0.2.52", "192.0.2.52"])],
        [entry(partners: ["192.0.2.52", "192.0.2.60"])],
        // Each entry alone is consistent, but one's unused partner is the other's server.
        [entry(), entry(profileID: "7f9619ff-8b86-4011-b42d-00c04fc964ff", servers: ["192.0.2.52"], partners: ["192.0.2.53"])],
    ])
    func entryRefusals(_ entries: [String]) {
        #expect(refusal(record(entries: entries)) == .invalidEntry)
    }
}
