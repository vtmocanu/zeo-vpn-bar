import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Route slice S3: the single-lease plan. Synthetic documentation values; the
// physical interface is index 4 and the tunnel index 9.

private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private let gateway = address("203.0.113.50")
private let defaultV4 = KernelRoute(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1"), scope: 0), interfaceIndex: 4,
                                    flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
private let defaultV6 = KernelRoute(prefix: prefix("::/0"), gateway: .address(address("fe80::1"), scope: 4), interfaceIndex: 4,
                                    flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))

private func metadata(v4: [String] = [], v4Exclude: [String] = [], v6: [String] = [], v6Exclude: [String] = [], gateway: IPAddressLiteral = gateway,
                      ipv6: Bool = true, overflow: EngineNetworkOverflow = [],
                      offers: (AllTrafficOffer, AllTrafficOffer) = (.unclear, .unclear)) throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")),
        ipv6: ipv6 ? IPv6Assignment(address: address("2001:db8:9::2"), prefixLength: 64) : nil, mtu: 1_400,
        dnsServers: [address("198.51.100.53")], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: v4.map(prefix), ipv4SplitExclude: v4Exclude.map(prefix), ipv6SplitInclude: v6.map(prefix), ipv6SplitExclude: v6Exclude.map(prefix),
        gatewayAddress: gateway, overflow: overflow, allTrafficIPv4: offers.0, allTrafficIPv6: offers.1)
}

private func input(_ metadata: EngineNetworkMetadata, routes: [KernelRoute]? = [defaultV4, defaultV6], lans: [IPPrefix]? = [],
                   resolvers: [IPAddressLiteral]? = [], journaled: [LeaseJournalSnapshot.ProtectionRoute] = [],
                   hosts: [IPAddressLiteral] = [address("198.51.100.200"), address("2001:db8:9::2")],
                   tunnel: UInt32 = 9, helperTunnels: Set<UInt32> = [9], leftOut: [String] = [],
                   added: [String] = []) -> RouteSlicePlan.Input {
    .init(leaseID: syntheticLeaseID(1), metadata: metadata, leftOutRoutes: leftOut.map(prefix), addedRoutes: added.map(prefix), tunnelIndex: tunnel, helperTunnelInterfaces: helperTunnels, helperTunnelHosts: hosts,
          localNetworks: lans, systemResolvers: resolvers, kernelRoutes: routes, journaledProtections: journaled)
}

@Suite("Route slice: single-lease route plan")
struct RouteSlicePlanTests {
    @Test("includes become unscoped tunnel routes; a covered gateway gets an unscoped host protection via its underlying route")
    func basicPlan() throws {
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/24", "203.0.113.0/24"])))
        #expect(plan.outcome == .planned)
        #expect(plan.tunnelRoutes == [prefix("198.51.100.0/24"), prefix("203.0.113.0/24")].map {
            RouteRequest(prefix: $0, gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
        })
        #expect(plan.protections == [.init(destination: "203.0.113.50/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil,
                                           gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .intent)])
        #expect(plan.skipped.isEmpty && plan.dnsServersNotApplied == 1 && plan.dnsDomainsNotApplied == 0)
    }

    @Test("an IPv6 gateway over a link-local next hop is protected with that interface's scope")
    func ipv6LinkLocalNextHop() throws {
        let plan = try RouteSlicePlan.make(input(try metadata(v6: ["2001:db8:5::/48"], gateway: address("2001:db8:5::50"))))
        #expect(plan.protections == [.init(destination: "2001:db8:5::50/128", gatewayKind: .address, gateway: "fe80::1", gatewayIndex: nil,
                                           gatewayScope: 4, interfaceIndex: 4, scoped: false, phase: .intent)])
    }

    /// M2a of PRD #5: what the server offers is only passed on.
    @Test("an offer of all traffic changes no route plan", arguments: [[], ["0.0.0.0/0"], ["198.51.100.0/24", "0.0.0.0/1", "128.0.0.0/1"]])
    func offers(includes: [String]) throws {
        let plan = try RouteSlicePlan.make(input(try metadata(v4: includes)))
        #expect(!plan.tunnelRoutes.contains { $0.prefix.length < 8 })
        for ipv4 in AllTrafficOffer.allCases {
            for ipv6 in AllTrafficOffer.allCases {
                #expect(try RouteSlicePlan.make(input(try metadata(v4: includes, offers: (ipv4, ipv6)))) == plan)
            }
        }
    }

    @Test("no includes is distinct from every include being skipped")
    func emptyOutcomes() throws {
        #expect(try RouteSlicePlan.make(input(try metadata())).outcome == .noSplitRoutes)
        let skipped = try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/24"], v4Exclude: ["198.51.100.0/24"])))
        #expect(skipped.outcome == .planned && skipped.tunnelRoutes.isEmpty)
        #expect(skipped.skipped == [.init(prefix: prefix("198.51.100.0/24"), reason: .excluded)])
    }

    @Test("every preprocessing reason is reported per prefix", arguments: [
        ("0.0.0.0/1", RouteSlicePlan.SkipReason.requiresFullTunnel), ("127.0.0.0/8", .specialPurpose),
        ("192.0.2.0/24", .localNetwork), ("2001:db8:7::/48", .familyUnavailable),
    ])
    func preprocessingReasons(include: String, reason: RouteSlicePlan.SkipReason) throws {
        let v6 = include.contains(":")
        let plan = try RouteSlicePlan.make(input(try metadata(v4: v6 ? [] : [include], v6: v6 ? [include] : [], ipv6: !v6),
                                                 lans: [prefix("192.0.2.0/24")],
                                                 hosts: v6 ? [address("198.51.100.200")] : [address("198.51.100.200"), address("2001:db8:9::2")]))
        #expect(plan.skipped.contains(.init(prefix: prefix(include), reason: reason)))
    }

    @Test("identical fragments from different includes are planned once")
    func duplicateFragments() throws {
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/23", "198.51.101.0/24"], v4Exclude: ["198.51.100.0/24"])))
        #expect(plan.tunnelRoutes.map(\.prefix) == [prefix("198.51.101.0/24")])
    }

    @Test("a route covering an unprotectable gateway is skipped; a foreign host route is reused, never journaled")
    func unprotectableAndReuse() throws {
        let unprotectable = try RouteSlicePlan.make(input(try metadata(v4: ["203.0.113.0/24"]), routes: [defaultV6]))
        #expect(unprotectable.tunnelRoutes.isEmpty && unprotectable.skipped == [.init(prefix: prefix("203.0.113.0/24"), reason: .unprotectable)])
        let host = KernelRoute(prefix: prefix("203.0.113.50/32"), gateway: .address(address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                               flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC))
        let reused = try RouteSlicePlan.make(input(try metadata(v4: ["203.0.113.0/24"]), routes: [defaultV4, host]))
        #expect(reused.protections.isEmpty && reused.reusedHostRoutes == [gateway] && reused.tunnelRoutes.count == 1)
    }

    @Test("a kernel row matching a journaled protection is excluded from the underlying table, whatever its family position")
    func journaledRowsExcluded() throws {
        let ours = LeaseJournalSnapshot.ProtectionRoute(destination: "203.0.113.50/32", gatewayKind: .address, gateway: "192.0.2.254",
                                                         gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .applied)
        let row = RouteTableDouble.row(for: try #require(ours.request))
        // Mixed families in one array: IDs come from one enumeration.
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["203.0.113.0/24"]), routes: [defaultV6, row, defaultV4], journaled: [ours]))
        #expect(plan.reusedHostRoutes.isEmpty)
        #expect(plan.protections.map(\.gateway) == ["192.0.2.1"])
    }

    @Test("both identities of a changing record are the helper's: neither row is reused as a foreign host or taken as underlying",
          arguments: [false, true])
    func changingRowsExcluded(targetStands: Bool) throws {
        let previous = LeaseJournalSnapshot.ProtectionRoute(destination: "203.0.113.50/32", gatewayKind: .address, gateway: "192.0.2.254",
                                                             gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .applied)
        let target = LeaseJournalSnapshot.ProtectionRoute(destination: "203.0.113.50/32", gatewayKind: .address, gateway: "192.0.2.253",
                                                           gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .intent)
        let changing = target.changing(from: previous)
        let row = RouteTableDouble.row(for: try #require((targetStands ? target : previous).request))
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["203.0.113.0/24"]), routes: [defaultV4, row], journaled: [changing]))
        #expect(plan.reusedHostRoutes.isEmpty)
        #expect(plan.protections.map(\.gateway) == ["192.0.2.1"])
    }

    @Test("the cap keeps the first routes, and a capped-away route needs no protection")
    func capPrunesProtections() throws {
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/24", "203.0.113.0/24"])), maximumTunnelRoutes: 1)
        #expect(plan.tunnelRoutes.map(\.prefix) == [prefix("198.51.100.0/24")])
        #expect(plan.skipped == [.init(prefix: prefix("203.0.113.0/24"), reason: .overCap)] && plan.protections.isEmpty)
    }

    @Test("unknown reads, route overflow, inconsistent tunnel facts and oversized tables refuse the plan; known-empty reads do not")
    func refusals() throws {
        let m = try metadata(v4: ["198.51.100.0/24"])
        #expect(throws: RouteSlicePlan.Refusal.localNetworksUnknown) { try RouteSlicePlan.make(input(m, lans: nil)) }
        #expect(throws: RouteSlicePlan.Refusal.resolversUnknown) { try RouteSlicePlan.make(input(m, resolvers: nil)) }
        #expect(throws: RouteSlicePlan.Refusal.routesUnknown) { try RouteSlicePlan.make(input(m, routes: nil)) }
        // Truncated include or exclude lists refuse: a dropped exclude could
        // route excluded traffic into the tunnel.
        #expect(throws: RouteSlicePlan.Refusal.metadataOverflow) {
            try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/24"], v4Exclude: ["198.51.100.128/25"], overflow: .routePrefixes)))
        }
        #expect(throws: RouteSlicePlan.Refusal.metadataOverflow) {
            try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/24"], overflow: [.routePrefixes, .searchDomains])))
        }
        // DNS and search-domain overflow, the option-scan bound included
        // (a DNS kind), never refuse complete route lists.
        for kinds: EngineNetworkOverflow in [.searchDomains, .dnsServers, .splitDNSDomains, [.dnsServers, .splitDNSDomains, .searchDomains]] {
            let plan = try RouteSlicePlan.make(input(try metadata(v4: ["198.51.100.0/24"], v4Exclude: ["198.51.100.128/25"], overflow: kinds)))
            #expect(plan.outcome == .planned)
            #expect(plan.tunnelRoutes.map(\.prefix) == [prefix("198.51.100.0/25")])
        }
        #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try RouteSlicePlan.make(input(m, hosts: [])) }
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) {
            try RouteSlicePlan.make(input(m, routes: Array(repeating: defaultV4, count: RouteSlicePlan.maximumKernelRoutes + 1)))
        }
        // Known-empty LANs, resolvers and routes: a plan whose gateway is not covered.
        #expect(try RouteSlicePlan.make(input(m, routes: [], lans: [], resolvers: [])).tunnelRoutes.count == 1)
    }

    @Test("covered system resolvers are protected up to the eighth; a route covering the ninth is unprotectable")
    func resolvers() throws {
        let resolvers = (1...9).map { address("203.0.113.\(100 + $0)") }
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["203.0.113.96/29", "203.0.113.108/30"]), resolvers: resolvers))
        // Resolvers 1-3 (.101-.103) lie inside the /29 (.96-.103) and get host protections.
        #expect(plan.tunnelRoutes.map(\.prefix) == [prefix("203.0.113.96/29")])
        #expect(plan.protections.map(\.destination) == (1...3).map { "203.0.113.\(100 + $0)/32" })
        // .108/30 covers resolver 9 (.109), beyond the first eight.
        #expect(plan.skipped == [.init(prefix: prefix("203.0.113.108/30"), reason: .unprotectable)])
    }

    @Test("an on-link underlying route yields a link protection on that interface")
    func linkNextHop() throws {
        let onLink = KernelRoute(prefix: prefix("203.0.113.0/26"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP))
        let plan = try RouteSlicePlan.make(input(try metadata(v4: ["203.0.113.0/24"]), routes: [defaultV4, onLink]))
        #expect(plan.protections == [.init(destination: "203.0.113.50/32", gatewayKind: .link, gateway: nil, gatewayIndex: 4,
                                           gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .intent)])
    }

    @Test("a route that covers the Mac's router needs a more specific on-link route to it on the same interface; else it is left out")
    func router() throws {
        func row(_ text: String, interface: UInt32 = 4, flags: Int32 = 0) -> KernelRoute {
            KernelRoute(prefix: prefix(text), gateway: .link(index: interface), interfaceIndex: interface, flags: UInt32(RTF_UP | flags))
        }
        let m = try metadata(v4: ["192.0.0.0/16", "198.51.100.0/24"]), wide = row("192.0.0.0/8")
        let kept = [prefix("192.0.0.0/16"), prefix("198.51.100.0/24")], left = [prefix("198.51.100.0/24")]
        let cases: [(name: String, rows: [KernelRoute], routes: [IPPrefix])] = [
            ("host route", [wide, row("192.0.2.1/32")], kept),
            ("smaller local network", [row("192.0.2.0/24")], kept),
            ("host route beside a learned neighbour", [wide, row("192.0.2.1/32"), row("192.0.2.1/32", flags: RTF_LLINFO)], kept),
            ("only the wider network", [wide], left),
            ("nothing but the default route", [], left),
            ("only a learned neighbour", [wide, row("192.0.2.1/32", flags: RTF_LLINFO)], left),
            ("host route for one interface only", [wide, row("192.0.2.1/32", flags: RTF_IFSCOPE)], left),
            ("host route on another interface", [wide, row("192.0.2.1/32", interface: 5)], left),
            ("host route in the helper's own tunnel", [wide, row("192.0.2.1/32", interface: 9)], left),
            ("host route that refuses", [wide, row("192.0.2.1/32", flags: RTF_REJECT)], left),
        ]
        for one in cases {
            let plan = try RouteSlicePlan.make(input(m, routes: [defaultV4, defaultV6] + one.rows))
            #expect(plan.tunnelRoutes.map(\.prefix) == one.routes, "\(one.name)")
            #expect(plan.skipped == (one.routes == kept ? [] : [.init(prefix: prefix("192.0.0.0/16"), reason: .unprotectable)]), "\(one.name)")
        }
    }

    @Test("context bounds, cap range, interface indices and invalid journal records are refused before any scan")
    func boundsAndIndices() throws {
        let m = try metadata(v4: ["198.51.100.0/24"])
        let invalid = LeaseJournalSnapshot.ProtectionRoute(destination: "not-a-prefix", gatewayKind: .address, gateway: "192.0.2.1",
                                                           gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .applied)
        #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try RouteSlicePlan.make(input(m, journaled: [invalid])) }
        // Records that convert to a request but fail journal validation.
        func record(_ destination: String, gateway: String = "192.0.2.1", scope: UInt32 = 0, interface: UInt32 = 4) -> LeaseJournalSnapshot.ProtectionRoute {
            .init(destination: destination, gatewayKind: .address, gateway: gateway, gatewayIndex: nil, gatewayScope: scope,
                  interfaceIndex: interface, scoped: false, phase: .applied)
        }
        for bad in [record("203.0.113.0/24"), record("203.0.113.50/32", interface: 0), record("203.0.113.50/32", gateway: "2001:db8::1"),
                    record("2001:db8::50/128", gateway: "fe80::1", scope: 5)] {
            #expect(bad.request != nil)
            #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try RouteSlicePlan.make(input(m, journaled: [bad])) }
        }
        for cap in [-1, RouteSlicePlan.maximumTunnelRoutes + 1] {
            #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try RouteSlicePlan.make(input(m), maximumTunnelRoutes: cap) }
        }
        #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try RouteSlicePlan.make(input(m, tunnel: 70_000, helperTunnels: [70_000])) }
        #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try RouteSlicePlan.make(input(m, helperTunnels: [9, 0])) }
        let many = (1...RouteSlicePlan.maximumSystemResolvers + 1).map { address("198.18.\($0 / 256).\($0 % 256)") }
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try RouteSlicePlan.make(input(m, resolvers: many)) }
        let journaled = Array(repeating: LeaseJournalSnapshot.ProtectionRoute(
            destination: "203.0.113.50/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
            interfaceIndex: 4, scoped: false, phase: .applied), count: RouteSlicePlan.maximumJournaledProtections + 1)
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try RouteSlicePlan.make(input(m, journaled: journaled)) }
    }

    @Test("matching and both evaluations share one operation budget; exhaustion refuses visibly")
    func operationBudget() throws {
        let m = try metadata(v4: ["198.51.100.0/24", "203.0.113.0/24"])
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try RouteSlicePlan.make(input(m), operationLimit: 3) }
        let journaled = (1...4).map { LeaseJournalSnapshot.ProtectionRoute(
            destination: "203.0.113.\($0)/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
            interfaceIndex: 4, scoped: false, phase: .applied) }
        // 2 rows x 4 records = 8 matching operations alone.
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try RouteSlicePlan.make(input(m, journaled: journaled), operationLimit: 7) }
        _ = try RouteSlicePlan.make(input(m, journaled: journaled))
        // Exactly the first evaluation's cost: the second must exhaust the
        // shared budget (a per-evaluation budget would pass).
        let snapshot = ProtectedRouteModel.Snapshot(routes: KernelRouteSnapshot.routes([defaultV4, defaultV6]), helperOwnedRouteIDs: [],
            helperTunnelInterfaces: [9], gateways: [.init(leaseID: syntheticLeaseID(1), address: gateway)], systemResolvers: [])
        var probe = try ProtectedRouteModel.OperationBudget(limit: 1_000_000)
        _ = try ProtectedRouteModel.evaluate([prefix("198.51.100.0/24"), prefix("203.0.113.0/24")].map { .init(leaseID: syntheticLeaseID(1), prefix: $0) },
                                             snapshot: snapshot, inputLimit: 100, budget: &probe)
        let firstCost = 1_000_000 - probe.remaining
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try RouteSlicePlan.make(input(m), operationLimit: firstCost) }
        _ = try RouteSlicePlan.make(input(m), operationLimit: 2 * firstCost)
    }

    @Test("a valid plan can skip far more than 1,024 prefixes; the report carries the exact overflow, within the wire bound")
    func exactOverflow() throws {
        // 32 disjoint /48 includes, each excluding one /128: 80 fragments each.
        let blocks = (0..<32).map { "2001:db8:\(String(0x100 + $0, radix: 16))::" }
        let plan = try RouteSlicePlan.make(input(try metadata(v6: blocks.map { "\($0)/48" }, v6Exclude: blocks.map { "\($0)1/128" })))
        #expect(plan.tunnelRoutes.count == RouteSlicePlan.maximumTunnelRoutes)
        #expect(plan.skipped.count == 2_560 - 512 && plan.skipped.allSatisfy { $0.reason == .overCap })
        let report = RouteSliceApplier.Report(plan: plan, installed: plan.tunnelRoutes, foreignRoutes: [])
        let wire = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: try metadata(), retained: 0))
        #expect(wire.skipped.count == EngineNetworkReport.maximumSkipped && wire.skippedOverflow == 2_016 && wire.installedRouteCount == 512)
        // Every skipped prefix is charged to the preprocessing budget.
        #expect(RouteSlicePlan.preprocessingWorkLimit <= Int(EngineNetworkReport.maximumSkippedOverflow))
    }
}
