import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime

// PRD #93: which addresses two connected VPNs both have routes for, and which
// VPN is used. Documentation prefixes only.

private typealias Report = EngineNetworkReport
private func net(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private func ip(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }

private let a = ProfileID(), b = ProfileID(), c = ProfileID()

private func skip(_ prefix: String, _ reason: Report.SkipReason) -> Report.Skipped { .init(prefix: net(prefix), reason: reason) }

/// A connected VPN. Without a count, the report has the one that fits.
private func vpn(
    _ id: ProfileID, _ includes: [String], excludes: [String] = [], skipped: [Report.Skipped] = [], overflow: Int = 0,
    installed: Int? = nil, failure: Report.Failure? = nil, dns: Report.DNSState? = nil, servers: [String] = [],
    truncated: EngineNetworkOverflow = [], leftOut: [String] = [], usesRoutes: Bool = true
) throws -> RouteOverlap.VPN {
    func family(_ list: [String], v6: Bool) -> [IPPrefix] { list.map(net).filter { ($0.address.family == .ipv6) == v6 } }
    let metadata = try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: ip("203.0.113.200"), netmask: ip("255.255.255.255")),
        ipv6: IPv6Assignment(address: ip("2001:db8:9::1"), prefixLength: 64), mtu: 1_400,
        dnsServers: servers.map(ip), defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: family(includes, v6: false), ipv4SplitExclude: family(excludes, v6: false),
        ipv6SplitInclude: family(includes, v6: true), ipv6SplitExclude: family(excludes, v6: true),
        gatewayAddress: ip("203.0.113.10"), overflow: truncated)
    let plan = servers.isEmpty ? nil : try Report.DNSPlan(servers: servers.map(ip), matchDomainCount: 1, skippedServers: [])
    let count = installed ?? RouteOverlap.routes(metadata, excludes: (excludes + leftOut).map(net), skipped: skipped).count
    return .init(id: id, metadata: metadata, report: try Report(
        installedRouteCount: count, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: skipped,
        skippedOverflow: overflow, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: failure, dns: dns, dnsPlan: plan,
        leftOutRoutes: leftOut.map(net), usesGatewayRoutes: usesRoutes))
}

private func text(_ overlap: RouteOverlap?) -> [String] {
    (overlap?.parts ?? []).map { part in
        part.prefix.rawValue + " " + (part.used == a ? "a" : part.used == b ? "b" : part.used == c ? "c" : "?")
    }
}

@Suite("Route overlap")
struct RouteOverlapTests {
    @Test("the share of all public addresses is that of the routes in use, without what the user added")
    func publicShare() throws {
        // Built from numbers, so that no text here is an address of someone.
        let wide = (11..<23).map { "\($0).0.0.0/8" }
        #expect(try #require(try vpn(a, wide).publicShare) == (5, true))
        #expect(try #require(try vpn(a, wide, excludes: [wide[0]]).publicShare).percent == 4)
        #expect(try #require(try vpn(a, wide, leftOut: [wide[0]]).publicShare).percent == 4)
        // The user does not use what the gateway sends.
        #expect(try #require(try vpn(a, wide, installed: 0, usesRoutes: false).publicShare) == (0, true))
        // Another VPN has one.
        #expect(try #require(try vpn(a, wide, skipped: [.owned(net(wide[0]), by: b)]).publicShare).percent == 4)
        // A local network has one too. Only a route that the VPN keeps counts.
        #expect(try #require(try vpn(a, wide, skipped: [skip(wide[0], .localNetworkKept)]).publicShare) == (5, true))
        #expect(try #require(try vpn(a, wide, skipped: [skip(wide[0], .localNetworkGone)]).publicShare).percent == 4)
        // More was skipped than listed.
        let full = (0..<Report.maximumSkipped).map { skip("192.0.2.\($0)/32", .overCap) }
        #expect(try #require(try vpn(a, wide, skipped: full, overflow: 3).publicShare) == (5, false))
        // No route is applied.
        #expect(try vpn(a, wide, failure: .deadline).publicShare == nil)
        #expect(try vpn(a, wide, truncated: .routePrefixes).publicShare == nil)

        // The user added the last one; it counts once the gateway sends it too.
        func added(to sent: [String]) throws -> Int? {
            let vpn = try vpn(a, sent), report = vpn.report
            return RouteOverlap.VPN(id: a, metadata: vpn.metadata, report: try Report(
                installedRouteCount: 12, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: report.skipped,
                skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, addedRoutes: [net(wide[11])]
            )).publicShare?.percent
        }
        #expect(try added(to: Array(wide.dropLast())) == 4)
        #expect(try added(to: wide) == 5)
    }

    @Test("the same route in both: the VPN that has it is used")
    func sameRoute() throws {
        let overlaps = RouteOverlap.find([
            try vpn(a, ["192.0.2.0/24"]),
            try vpn(b, ["192.0.2.0/24", "198.51.100.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: a)]),
        ])
        #expect(overlaps.count == 1 && overlaps.first?.first == a && overlaps.first?.second == b)
        #expect(text(overlaps.first) == ["192.0.2.0/24 a"])
        #expect(overlaps.first?.isComplete == true)
    }

    @Test("routes of the gateway that a VPN does not use are shared with nobody")
    func notUsed() throws {
        #expect(RouteOverlap.find([try vpn(a, ["192.0.2.0/24"], installed: 0, usesRoutes: false), try vpn(b, ["192.0.2.0/24"])]).isEmpty)
    }

    @Test("a VPN has no route only when it does not use the gateway's and none of the user's is left", arguments: [
        ([String](), [String](), true), (["198.51.100.0/24"], [], false), (["198.51.100.0/24"], ["198.51.0.0/16"], true),
        (["198.51.100.0/24"], ["198.51.100.0/25", "198.51.100.128/25"], true), (["198.51.100.0/24"], ["198.51.100.0/25"], false),
    ])
    func noRoute(added: [String], leftOut: [String], isNone: Bool) throws {
        #expect(try RouteOverlap.leavesNoRoute(NetworkPolicy(excludedRoutes: leftOut.map(net), includedRoutes: added.map(net), usesGatewayRoutes: false)) == isNone)
        #expect(!RouteOverlap.leavesNoRoute(nil))
        #expect(try !RouteOverlap.leavesNoRoute(NetworkPolicy(excludedRoutes: [net("192.0.2.0/24")])))
    }

    @Test("one route inside the other: the smaller one is used, in either order and in both families", arguments: [
        ("198.51.100.0/24", "198.51.100.0/28"), ("2001:db8:1::/48", "2001:db8:1:2::/64"),
    ])
    func nested(wide: String, narrow: String) throws {
        #expect(text(RouteOverlap.find([try vpn(a, [wide]), try vpn(b, [narrow])]).first) == ["\(narrow) b"])
        #expect(text(RouteOverlap.find([try vpn(a, [narrow]), try vpn(b, [wide])]).first) == ["\(narrow) a"])
    }

    @Test("both ways in one pair: each is used for its own part")
    func bothWays() throws {
        let overlap = RouteOverlap.find([
            try vpn(a, ["198.51.100.0/24", "192.0.2.128/25"]), try vpn(b, ["198.51.100.64/26", "192.0.2.0/24"]),
        ]).first
        #expect(text(overlap) == ["192.0.2.128/25 a", "198.51.100.64/26 b"])
    }

    @Test("the smallest route decides per address, not per pair of routes")
    func halves() throws {
        let overlap = RouteOverlap.find([
            try vpn(a, ["198.51.0.0/16", "198.51.100.0/25", "198.51.100.128/25"]), try vpn(b, ["198.51.100.0/24"]),
        ]).first
        #expect(text(overlap) == ["198.51.100.0/24 a"])
        // With one half only, the other one goes to the /24.
        let half = RouteOverlap.find([
            try vpn(a, ["198.51.0.0/16", "198.51.100.0/25"]), try vpn(b, ["198.51.100.0/24"]),
        ]).first
        #expect(text(half) == ["198.51.100.0/25 a", "198.51.100.128/25 b"])
    }

    @Test("a third VPN with a smaller route is named for its part")
    func third() throws {
        let overlaps = RouteOverlap.find([
            try vpn(a, ["198.51.100.0/24"]), try vpn(b, ["198.51.0.0/16"]), try vpn(c, ["198.51.100.0/26"]),
        ])
        #expect(overlaps.map { [$0.first, $0.second] } == [[a, b], [a, c], [b, c]])
        #expect(text(overlaps[0]) == ["198.51.100.0/26 c", "198.51.100.64/26 a", "198.51.100.128/25 a"])
        #expect(text(overlaps[1]) == ["198.51.100.0/26 c"])
        // Both skipped a route that the third one has.
        let held = RouteOverlap.find([
            try vpn(a, ["192.0.2.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: c)]),
            try vpn(b, ["192.0.2.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: c)]), try vpn(c, ["192.0.2.0/24"]),
        ])
        #expect(held.map(text) == Array(repeating: ["192.0.2.0/24 c"], count: 3))
    }

    @Test("excludes remove a shared range, or leave smaller routes that then win")
    func excludes() throws {
        #expect(RouteOverlap.find([
            try vpn(a, ["198.51.100.0/24"], excludes: ["198.51.100.0/28"]), try vpn(b, ["198.51.100.0/28"]),
        ]).isEmpty)
        // The /24 without one address is eight routes, all smaller than the /24.
        let first = try vpn(a, ["198.51.100.0/24"], excludes: ["198.51.100.255/32"])
        #expect(first.report.installedRouteCount == 8)
        let overlap = RouteOverlap.find([first, try vpn(b, ["198.51.100.0/24"])]).first
        #expect(Set((overlap?.parts ?? []).map(\.used)) == [a])
        #expect(overlap?.parts.last?.prefix == net("198.51.100.254/32"))
    }

    @Test("a range the user leaves out of one VPN is not shared, whichever VPN it is")
    func leftOut() throws {
        let whole = try vpn(a, ["198.51.100.0/24"], leftOut: ["198.51.100.0/24"])
        #expect(RouteOverlap.find([whole, try vpn(b, ["198.51.100.0/24"])]).isEmpty)
        #expect(RouteOverlap.find([try vpn(b, ["198.51.100.0/24"]), whole]).isEmpty)
        let half = RouteOverlap.find([
            try vpn(a, ["198.51.100.0/24"], leftOut: ["198.51.100.0/25"]), try vpn(b, ["198.51.0.0/16"]),
        ]).first
        #expect(text(half) == ["198.51.100.128/25 a"] && half?.isComplete == true)
    }

    @Test("a skipped include is dropped whole, before the excludes would cut it into routes")
    func skippedDefault() throws {
        let wide = try vpn(a, ["0.0.0.0/0", "192.0.2.0/24"], excludes: ["203.0.113.0/24"], skipped: [skip("0.0.0.0/0", .requiresFullTunnel)])
        #expect(wide.report.installedRouteCount == 1)
        #expect(RouteOverlap.find([wide, try vpn(b, ["198.51.100.0/24"])]).isEmpty)
    }

    @Test("a route that a local network has too is shared like any other while the VPN keeps it")
    func keptBesideLocalNetwork() throws {
        let kept = try vpn(a, ["198.51.100.0/24"], skipped: [skip("198.51.100.0/24", .localNetworkKept)])
        #expect(kept.report.installedRouteCount == 1)
        let overlap = RouteOverlap.find([kept, try vpn(b, ["198.51.0.0/16"])]).first
        #expect(text(overlap) == ["198.51.100.0/24 a"] && overlap?.isComplete == true)
    }

    @Test("a skipped route is no route, whatever the reason",
          arguments: Report.SkipReason.allCases.filter { $0 != .ownedByOtherProfile && $0 != .localNetworkKept })
    private func everyReason(_ reason: Report.SkipReason) throws {
        let overlaps = RouteOverlap.find([
            try vpn(a, ["192.0.2.0/24"], skipped: [skip("192.0.2.0/24", reason)]), try vpn(b, ["192.0.2.0/24"]),
        ])
        #expect(overlaps.isEmpty)
    }

    // MARK: When no VPN is named

    @Test("a count that does not fit gives no name", arguments: [0, 2])
    func wrongCount(_ installed: Int) throws {
        let overlap = RouteOverlap.find([
            try vpn(a, ["198.51.100.0/24"], installed: installed), try vpn(b, ["198.51.100.0/28"]),
        ]).first
        #expect(text(overlap) == ["198.51.100.0/28 ?"])
        #expect(overlap?.isComplete == true)
    }

    @Test("a VPN that does not touch the shared addresses needs no fitting count")
    func untouched() throws {
        let overlaps = RouteOverlap.find([
            try vpn(a, ["198.51.100.0/24"]), try vpn(b, ["198.51.100.0/28"]), try vpn(c, ["192.0.2.0/24"], installed: 9),
        ])
        #expect(overlaps.map(text) == [["198.51.100.0/28 b"]])
    }

    @Test("two reports of different moments that both have the route give no name")
    func heldTwice() throws {
        #expect(text(RouteOverlap.find([try vpn(a, ["192.0.2.0/24"]), try vpn(b, ["192.0.2.0/24"])]).first) == ["192.0.2.0/24 ?"])
        // Or neither has it.
        let neither = RouteOverlap.find([
            try vpn(a, ["192.0.2.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: b)]),
            try vpn(b, ["192.0.2.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: a)]),
        ])
        #expect(text(neither.first) == ["192.0.2.0/24 ?"])
    }

    @Test("the DNS state decides which count fits")
    func dnsStates() throws {
        func used(_ dns: Report.DNSState?, _ servers: [String], extra: Int, includes: [String] = ["198.51.100.0/24"]) throws -> [String] {
            text(RouteOverlap.find([
                try vpn(a, includes, installed: includes.count + extra, dns: dns, servers: servers), try vpn(b, ["198.51.100.0/28"]),
            ]).first)
        }
        let known = ["198.51.100.0/28 b"], unknown = ["198.51.100.0/28 ?"]
        for state in [nil, Report.DNSState.publicationHeld, .notApplied] {
            #expect(try used(state, [], extra: 0) == known)
            #expect(try used(state, [], extra: 1) == unknown)
        }
        // A server and the address that shares its guard.
        #expect(try used(.configured, ["198.51.100.53"], extra: 2) == known)
        #expect(try used(.configured, ["198.51.100.53", "198.51.100.61"], extra: 4) == known)
        // Its own route is one of the VPN's routes already.
        #expect(try used(.configured, ["198.51.100.53"], extra: 1, includes: ["198.51.100.0/24", "198.51.100.53/32"]) == known)
        // A neighbour that got no route cannot be told from a missing route.
        #expect(try used(.configured, ["198.51.100.53"], extra: 1) == unknown)
        for state in [Report.DNSState.failed, .failedCleanupPending, .cleanupPending] {
            for extra in 0...2 { #expect(try used(state, ["198.51.100.53"], extra: extra) == unknown) }
        }
    }

    // MARK: Lists that were cut, and failures

    @Test("with a cut list only a skip that names the other VPN counts")
    func cutList() throws {
        let filler = (0..<31).map { skip("203.0.113.\($0)/32", .localNetwork) }
        let cut = try vpn(b, ["192.0.2.0/24", "198.51.100.0/28"], skipped: [.owned(net("192.0.2.0/24"), by: a)] + filler, overflow: 3)
        let overlap = RouteOverlap.find([try vpn(a, ["192.0.2.0/24", "198.51.100.0/24"]), cut]).first
        #expect(text(overlap) == ["192.0.2.0/24 ?"])
        #expect(overlap?.isComplete == false && overlap?.digest == nil)
        // The nested range alone is not certain.
        let nested = try vpn(b, ["198.51.100.0/28"], skipped: filler + [skip("203.0.113.31/32", .localNetwork)], overflow: 3)
        #expect(RouteOverlap.find([try vpn(a, ["198.51.100.0/24"]), nested]).isEmpty)
    }

    @Test("a VPN whose routes are not applied takes no part; a failed takeover leaves the others")
    func failures() throws {
        let other = try vpn(b, ["198.51.100.0/28"])
        for failure in Report.Failure.allCases {
            let overlaps = RouteOverlap.find([try vpn(a, ["198.51.100.0/24"], failure: failure), other])
            #expect(overlaps.isEmpty == (failure != .takeoverFailed), "\(failure)")
        }
        #expect(RouteOverlap.find([try vpn(a, ["198.51.100.0/24"], truncated: .routePrefixes), other]).isEmpty)
        #expect(RouteOverlap.find([other]).isEmpty && RouteOverlap.find([]).isEmpty)
    }

    @Test("without names, neighbouring parts are one again and the digest stays")
    func unnamed() throws {
        let overlap = try #require(RouteOverlap.find([
            try vpn(a, ["198.51.0.0/16", "198.51.100.0/25"]), try vpn(b, ["198.51.100.0/24"]),
        ]).first)
        #expect(overlap.parts.count == 2)
        #expect(text(overlap.unnamed()) == ["198.51.100.0/24 ?"])
        #expect(overlap.unnamed().digest == overlap.digest && overlap.unnamed().unnamed() == overlap.unnamed())
    }

    // MARK: Digest

    @Test("the digest names the addresses, not the routes, their order or the VPN that is used")
    func digest() throws {
        func digest(_ first: [String], _ second: [String], swapped: Bool = false) throws -> String? {
            let pair = [try vpn(a, first), try vpn(b, second)]
            return RouteOverlap.find(swapped ? pair.reversed() : pair).first?.digest
        }
        let whole = try digest(["198.51.100.0/24"], ["198.51.0.0/16"])
        #expect(whole?.count == 64)
        #expect(try digest(["198.51.100.128/25", "198.51.100.0/25"], ["198.51.0.0/16"]) == whole)
        #expect(try digest(["198.51.0.0/16"], ["198.51.100.0/24"]) == whole)
        #expect(try digest(["198.51.100.0/24"], ["198.51.0.0/16"], swapped: true) == whole)
        #expect(try digest(["198.51.100.0/25"], ["198.51.0.0/16"]) != whole)
        #expect(try digest(["198.51.100.0/24", "192.0.2.0/24"], ["198.51.0.0/16", "192.0.2.0/28"]) != whole)
        // Which of the two has the common route changes with the order of connecting.
        let owned = [try vpn(a, ["192.0.2.0/24"]), try vpn(b, ["192.0.2.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: a)])]
        let other = [try vpn(a, ["192.0.2.0/24"], skipped: [.owned(net("192.0.2.0/24"), by: b)]), try vpn(b, ["192.0.2.0/24"])]
        #expect(RouteOverlap.find(owned).first?.digest == RouteOverlap.find(other).first?.digest)
    }

    // MARK: Address arithmetic

    @Test("blocks fill a range exactly at both ends of each family", arguments: [
        "0.0.0.0/0", "255.255.255.255/32", "128.0.0.0/1", "198.51.100.0/23", "::/0", "::/64", "2001:db8::/63", "2001:db8::/65",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "8000::/1",
    ])
    func blocks(_ prefix: String) {
        let block = AddressBlock(net(prefix))
        #expect(block.isAligned && block.range.blocks == [block] && block.prefix == net(prefix))
        #expect(block.range.subtracting([block.range]).isEmpty)
        #expect(block.range.subtracting([]) == [block.range])
    }

    @Test("neighbours join across the middle of an IPv6 address, and never across the families")
    func joining() {
        func range(_ text: String) -> AddressRange { AddressBlock(net(text)).range }
        #expect(AddressRange.joined([range("2001:db8:0:1::/64"), range("2001:db8::/64")]) == [range("2001:db8::/63")])
        #expect(AddressRange.joined([range("::/0"), range("0.0.0.0/0")]) == [range("0.0.0.0/0"), range("::/0")])
        #expect(range("2001:db8::/63").subtracting([range("2001:db8::/64")]) == [range("2001:db8:0:1::/64")])
    }
}
