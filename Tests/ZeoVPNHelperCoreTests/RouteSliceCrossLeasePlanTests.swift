import Darwin
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M2 step 2: one lease planned against the other live leases. Pure fixtures;
// documentation prefixes only. See CrossLeaseFixture for the fake section.

private typealias F = CrossLeaseFixture
private typealias Push = CrossLeaseFixture.Push
private let a = F.Lease.number(1), b = F.Lease.number(2), c = F.Lease.number(3)

private func link(_ prefix: String, _ lease: F.Lease) -> RouteRequest {
    RouteRequest(prefix: F.prefix(prefix), gateway: .link(index: lease.tunnel), interfaceIndex: lease.tunnel, scoped: false)
}

private func protection(_ destination: String, via gateway: String, scope: UInt32 = 0,
                        phase: LeaseJournalSnapshot.ProtectionRoute.Phase = .intent) -> LeaseJournalSnapshot.ProtectionRoute {
    .init(destination: destination, gatewayKind: .address, gateway: gateway, gatewayIndex: nil, gatewayScope: scope,
          interfaceIndex: 4, scoped: false, phase: phase)
}

private func withoutCrossLease(_ plan: RouteSlicePlan.Plan) -> RouteSlicePlan.Plan {
    var plan = plan
    plan.crossLease = nil
    return plan
}

/// The same facts as a single-lease input and as a cross-lease input with an
/// empty ownership view and only this lease live.
struct CrossLeaseLegacyCase: CustomTestStringConvertible, Sendable {
    let name: String
    let push: CrossLeaseFixture.Push
    let gateway: String?
    var rows: [KernelRoute] = [F.defaultV4, F.defaultV6]
    var lans: [String] = []
    var resolvers: [String] = []
    var cap = RouteSlicePlan.maximumTunnelRoutes
    var testDescription: String { name }

    func inputs() throws -> (single: RouteSlicePlan.Input, cross: RouteSlicePlan.Input) {
        let lease = F.Lease.number(1, gateway: gateway)
        var single = RouteSlicePlan.Input(
            leaseID: lease.id, metadata: try F.metadata(lease, push), leftOutRoutes: push.leftOut.map(F.prefix), addedRoutes: push.added.map(F.prefix),
            tunnelIndex: lease.tunnel, helperTunnelInterfaces: [lease.tunnel],
            helperTunnelHosts: [lease.hostV4, lease.hostV6], localNetworks: lans.map(F.prefix), systemResolvers: resolvers.map(F.address),
            kernelRoutes: rows, journaledProtections: [])
        let plain = single
        single.crossLease = .init(leases: [lease.live], ownership: .empty)
        return (plain, single)
    }
}

private let onLink = KernelRoute(prefix: F.prefix("203.0.113.0/26"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP))
private let foreignHost = KernelRoute(prefix: F.prefix("203.0.113.50/32"), gateway: .address(F.address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                                      flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC))

private let legacyCases: [CrossLeaseLegacyCase] = [
    .init(name: "IPv4 includes, covered gateway", push: Push(v4: ["198.51.100.0/24", "203.0.113.0/24"]), gateway: "203.0.113.50"),
    .init(name: "IPv6 include, link-local next hop", push: Push(v6: ["2001:db8:5::/48"]), gateway: "2001:db8:5::50"),
    .init(name: "partial excludes in both families",
          push: Push(v4: ["198.51.100.0/24"], v4Exclude: ["198.51.100.128/25"], v6: ["2001:db8:7::/48"], v6Exclude: ["2001:db8:7::/64"]),
          gateway: nil),
    .init(name: "acceptance example 4: local network wins", push: Push(v4: ["192.0.2.0/24", "192.0.0.0/16"]), gateway: nil,
          rows: [F.defaultV4, F.defaultV6, F.lanV4], lans: ["192.0.2.0/24"]),
    .init(name: "acceptance example 5: off-link resolver", push: Push(v4: ["203.0.113.0/24"]), gateway: nil,
          rows: [F.defaultV4, F.defaultV6, F.lanV4], lans: ["192.0.2.0/24"], resolvers: ["192.0.2.1", "203.0.113.53"]),
    .init(name: "nine resolvers", push: Push(v4: ["203.0.113.96/29", "203.0.113.108/30"]), gateway: nil,
          resolvers: (1...9).map { "203.0.113.\(100 + $0)" }),
    .init(name: "unprotectable gateway", push: Push(v4: ["203.0.113.0/24"]), gateway: "203.0.113.50", rows: [F.defaultV6]),
    .init(name: "reused foreign host", push: Push(v4: ["203.0.113.0/24"]), gateway: "203.0.113.50", rows: [F.defaultV4, foreignHost]),
    .init(name: "on-link underlying route", push: Push(v4: ["203.0.113.0/24"]), gateway: "203.0.113.50", rows: [F.defaultV4, onLink]),
    .init(name: "cap without protections", push: Push(v4: ["198.51.100.0/24", "203.0.113.0/24"], v6: ["2001:db8:5::/48"]), gateway: nil, cap: 2),
]

@Suite("Route slice: cross-lease route plan")
struct RouteSliceCrossLeasePlanTests {
    @Test("an empty ownership view with only this lease live reproduces the single-lease plan", arguments: legacyCases)
    func emptyViewIsLegacy(_ fixture: CrossLeaseLegacyCase) throws {
        let (single, cross) = try fixture.inputs()
        let legacy = try RouteSlicePlan.make(single, maximumTunnelRoutes: fixture.cap)
        let plan = try RouteSlicePlan.make(cross, maximumTunnelRoutes: fixture.cap)
        #expect(legacy.crossLease == nil)
        #expect(withoutCrossLease(plan) == legacy)
        let crossPlan = try #require(plan.crossLease)
        #expect(crossPlan.skipped.isEmpty && crossPlan.sharedProtections.isEmpty && crossPlan.repoints.isEmpty)
        #expect(crossPlan.newProtections.map(\.record) == legacy.protections)
        #expect(crossPlan.newProtections.allSatisfy { $0.holder == syntheticLeaseID(1) })
    }

    @Test("an exact key held by a non-helper row is skipped as foreign before any add; a scoped row is not",
          arguments: [("198.51.100.0/24", "192.0.2.254"), ("2001:db8:5::/48", "2001:db8:ffff::fe")])
    func plannedForeignRoute(include: String, gateway: String) throws {
        let v6 = include.contains(":")
        let push = v6 ? Push(v6: [include]) : Push(v4: [include])
        func plan(_ row: KernelRoute) throws -> (legacy: RouteSlicePlan.Plan, cross: RouteSlicePlan.Plan) {
            let (single, cross) = try CrossLeaseLegacyCase(name: "", push: push, gateway: nil, rows: [F.defaultV4, F.defaultV6, row]).inputs()
            return (try RouteSlicePlan.make(single), try RouteSlicePlan.make(cross))
        }
        let foreign = KernelRoute(prefix: F.prefix(include), gateway: .address(F.address(gateway), scope: 0), interfaceIndex: 4,
                                  flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
        let skipped = try plan(foreign)
        #expect(skipped.cross.tunnelRoutes.isEmpty)
        #expect(skipped.cross.crossLease?.skipped == [.init(prefix: F.prefix(include), reason: .foreignRoute)])
        // The single-lease plan attempts the add and relies on EEXIST; that
        // is the only difference.
        #expect(skipped.legacy.tunnelRoutes.map(\.prefix) == [F.prefix(include)])
        #expect(skipped.cross.skipped == skipped.legacy.skipped)

        let scoped = KernelRoute(prefix: F.prefix(include), gateway: foreign.gateway, interfaceIndex: 4,
                                 flags: foreign.flags | UInt32(RTF_IFSCOPE))
        #expect(try plan(scoped).cross.tunnelRoutes == [link(include, a)])
    }

    @Test("a row on this lease's own tunnel keeps the key only when the table or an in-flight addition names exactly that route",
          arguments: ["198.51.100.0/24", "2001:db8:5::/48"])
    func ownTunnelRows(include: String) throws {
        let push = include.contains(":") ? Push(v6: [include]) : Push(v4: [include])
        let route = link(include, a)
        func plan(_ row: KernelRoute, owned: Bool = false, inFlight: [RouteRequest] = []) throws -> RouteSlicePlan.Plan {
            var input = try CrossLeaseLegacyCase(name: "", push: push, gateway: nil, rows: [F.defaultV4, F.defaultV6, row]).inputs().cross
            input.crossLease = .init(leases: [a.live], ownership: .init(tunnelRoutes: owned ? [.init(owner: a.id, route: route)] : [], protections: []),
                                     inFlight: inFlight)
            return try RouteSlicePlan.make(input)
        }
        let foreign = [RouteSlicePlan.CrossLeasePlan.Skipped(prefix: F.prefix(include), reason: .foreignRoute)]
        let matching = F.tunnelRow(route)
        // Unowned and not in flight: something else put it there.
        #expect(try plan(matching).crossLease?.skipped == foreign)
        #expect(try plan(matching, owned: true).tunnelRoutes == [route])
        #expect(try plan(matching, inFlight: [route]).tunnelRoutes == [route])
        // Owned or in flight, but the row differs: foreign.
        let mismatched = KernelRoute(prefix: F.prefix(include), gateway: .link(index: a.tunnel), interfaceIndex: a.tunnel,
                                     flags: matching.flags | UInt32(RTF_GATEWAY))
        #expect(try plan(mismatched, owned: true).crossLease?.skipped == foreign)
        #expect(try plan(mismatched, inFlight: [route]).crossLease?.skipped == foreign)
        // An in-flight route must be this lease's, on its tunnel, and not in the table.
        #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try plan(matching, owned: true, inFlight: [route]) }
        #expect(throws: RouteSlicePlan.Refusal.invalidInput) { try plan(matching, inFlight: [link(include, b)]) }
    }

    @Test("a stale owner entry still reserves its key against other leases but never counts as a covering route",
          arguments: [false, true])
    func staleOwnerEntry(rowDiffers: Bool) throws {
        let gatewayB = F.Lease.number(2, gateway: "203.0.113.60")
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        net.admit(gatewayB, Push(v4: ["203.0.113.0/24", "198.51.100.0/24"]))
        // Live: A's route covers B's gateway, so B's plan protects it.
        #expect(try net.plan(gatewayB).crossLease?.newProtections.map(\.record.destination) == ["203.0.113.60/32"])
        let entry = link("203.0.113.0/24", a)
        net.missingRows = [entry]
        if rowDiffers {
            net.baseRows.append(KernelRoute(prefix: entry.prefix, gateway: .address(F.address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                                            flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC)))
        }
        let stale = try net.plan(gatewayB)
        #expect(stale.crossLease?.skipped == [.init(prefix: entry.prefix, reason: .ownedByOtherProfile(a.id))])
        #expect(stale.tunnelRoutes == [link("198.51.100.0/24", gatewayB)])
        #expect(stale.protections.isEmpty && stale.crossLease?.unprotectedOtherRoutes == [])
    }

    @Test("a helper-tunnel row without an owned, matching route marks the targets it may capture; an owned one does not",
          arguments: [false, true])
    func possiblyCaptured(ipv6: Bool) throws {
        let prefix = ipv6 ? "2001:db8:1::/48" : "203.0.113.0/24"
        let gatewayC = F.Lease.number(3, gateway: ipv6 ? "2001:db8:1::10" : "203.0.113.10")
        var net = F.Network()
        net.resolvers = [F.address(ipv6 ? "2001:db8:1::53" : "203.0.113.53")]
        try net.connect(a, ipv6 ? Push(v6: [prefix]) : Push(v4: [prefix]))
        net.admit(gatewayC, Push())
        net.pushes[gatewayC.id] = ipv6 ? Push(v6: ["2001:db8:c::/48"]) : Push(v4: ["198.51.100.0/24"])
        #expect(try net.plan(gatewayC).crossLease?.possiblyCapturedTargets == [])
        let route = link(prefix, a)
        net.missingRows = [route]
        net.baseRows.append(KernelRoute(prefix: route.prefix, gateway: .link(index: a.tunnel), interfaceIndex: a.tunnel,
                                        flags: UInt32(RTF_UP | RTF_STATIC)))
        let plan = try net.plan(gatewayC)
        #expect(plan.crossLease?.possiblyCapturedTargets == [gatewayC.gateway] + net.resolvers)
        // Reported only: not coverage, so no protection is planned from it.
        #expect(plan.protections.isEmpty)
        // The same row on a physical interface captures nothing.
        net.baseRows[net.baseRows.count - 1] = KernelRoute(prefix: route.prefix, gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP))
        #expect(try net.plan(gatewayC).crossLease?.possiblyCapturedTargets == [])
    }

    @Test("a row on another helper tunnel that no live lease owns is foreign; an owned key is skipped with its owner",
          arguments: [("198.51.100.0/24", "203.0.113.0/24"), ("2001:db8:1::/48", "2001:db8:2::/48")])
    func ownedAndStale(owned: String, other: String) throws {
        func push(_ prefixes: [String]) -> Push { owned.contains(":") ? Push(v6: prefixes) : Push(v4: prefixes) }
        var net = F.Network()
        try net.connect(a, push([owned]))
        net.admit(b, push([owned, other]))
        let planB = try net.plan(b)
        #expect(planB.tunnelRoutes == [link(other, b)])
        #expect(planB.crossLease?.skipped == [.init(prefix: F.prefix(owned), reason: .ownedByOtherProfile(a.id))])
        // The same row, with no owner in the table: a stale helper tunnel.
        var stale = net
        stale.view.tunnelRoutes = []
        stale.baseRows.append(F.tunnelRow(link(owned, a)))
        #expect(try stale.plan(b).crossLease?.skipped == [.init(prefix: F.prefix(owned), reason: .foreignRoute)])
    }

    @Test("acceptance example 3 (routes): the later lease skips the owned prefix, keeps its others, and takes it over on release",
          arguments: [("198.51.100.0/24", "203.0.113.0/24"), ("2001:db8:1::/48", "2001:db8:2::/48")])
    func acceptanceExampleThree(shared: String, own: String) throws {
        func push(_ prefixes: [String]) -> Push { shared.contains(":") ? Push(v6: prefixes) : Push(v4: prefixes) }
        var net = F.Network()
        try net.connect(a, push([shared]))
        let planB = try net.connect(b, push([shared, own]))
        #expect(planB.tunnelRoutes == [link(own, b)])
        #expect(planB.crossLease?.skipped == [.init(prefix: F.prefix(shared), reason: .ownedByOtherProfile(a.id))])
        let release = try net.release(a)
        guard case .added(let takeover) = try #require(release.takeovers.first { $0.leaseID == b.id }).outcome else {
            Issue.record("B did not take the prefix over"); return
        }
        #expect(takeover.additions == [link(shared, b)])
        #expect(takeover.plan.crossLease?.skipped == [])
        #expect(net.installed(b) == [F.prefix(own), F.prefix(shared)])
        #expect(net.view.tunnelRoutes.allSatisfy { $0.owner == b.id })
    }

    @Test("acceptance example 4 beside another lease: the LAN prefix is skipped, the covering /16 installs")
    func acceptanceExampleFour() throws {
        var net = F.Network()
        net.baseRows.append(F.lanV4)
        net.lans = [F.prefix("192.0.2.0/24")]
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        let plan = try net.connect(b, Push(v4: ["192.0.2.0/24", "192.0.0.0/16"]))
        #expect(plan.tunnelRoutes == [link("192.0.0.0/16", b)])
        #expect(plan.skipped == [.init(prefix: F.prefix("192.0.2.0/24"), reason: .localNetwork)])
        #expect(plan.crossLease?.skipped == [])
    }

    @Test("acceptance example 5: an off-link resolver gets one protection, shared by reference by a second covering lease",
          arguments: [("203.0.113.0/24", "203.0.113.0/25", "203.0.113.53", "192.0.2.1", UInt32(0)),
                      ("2001:db8:53::/48", "2001:db8:53::/49", "2001:db8:53::53", "fe80::1", UInt32(4))])
    func acceptanceExampleFive(wide: String, narrow: String, resolver: String, via: String, scope: UInt32) throws {
        func push(_ prefix: String) -> Push { wide.contains(":") ? Push(v6: [prefix]) : Push(v4: [prefix]) }
        var net = F.Network()
        net.baseRows.append(F.lanV4)
        net.lans = [F.prefix("192.0.2.0/24")]
        net.resolvers = [F.address("192.0.2.1"), F.address(resolver)]
        let host = "\(resolver)/\(resolver.contains(":") ? 128 : 32)"
        let planA = try net.connect(a, push(wide))
        #expect(planA.tunnelRoutes == [link(wide, a)])
        #expect(planA.protections == [protection(host, via: via, scope: scope)])
        #expect(planA.crossLease?.newProtections.map(\.holder) == [a.id] && planA.crossLease?.routeCount == 2)

        let planB = try net.connect(b, push(narrow))
        let cross = try #require(planB.crossLease)
        #expect(planB.protections.isEmpty && cross.newProtections.isEmpty)
        #expect(cross.sharedProtections == [.init(record: protection(host, via: via, scope: scope, phase: .applied), holder: a.id,
                                                  references: [a.id, b.id])])
        // Each referencing lease counts the shared protection once.
        #expect(cross.routeCount == 2 && cross.helperRouteCount == 3)
        #expect(net.view.protections.count == 1)

        let releaseA = try net.release(a)
        #expect(releaseA.transfers == [.init(record: protection(host, via: via, scope: scope, phase: .applied), from: a.id, to: b.id)])
        #expect(releaseA.deletions.isEmpty && releaseA.retained.map(\.references) == [[b.id]])
        let releaseB = try net.release(b)
        #expect(releaseB.deletions == [.init(record: protection(host, via: via, scope: scope, phase: .applied), holder: b.id)])
        #expect(releaseB.transfers.isEmpty && releaseB.retained.isEmpty)
    }

    @Test("holder rules: the gateway owner holds a gateway protection another lease's route needs, even when it is also a resolver")
    func gatewayHolder() throws {
        let gatewayA = F.Lease.number(1, gateway: "203.0.113.10")
        var net = F.Network()
        try net.connect(gatewayA, Push(v6: ["2001:db8:a::/48"]))
        let plan = try net.connect(b, Push(v4: ["203.0.113.0/24"]))
        let cross = try #require(plan.crossLease)
        #expect(cross.newProtections == [.init(record: protection("203.0.113.10/32", via: "192.0.2.1"), holder: gatewayA.id,
                                               references: [gatewayA.id])])
        // B does not reference A's gateway protection: it counts against A.
        #expect(cross.routeCount == 1)

        // A resolver that is also the gateway of a later, still connecting lease.
        var both = F.Network()
        both.resolvers = [F.address("203.0.113.20")]
        let gatewayB = F.Lease.number(2, gateway: "203.0.113.20")
        both.admit(a, Push(v4: ["203.0.113.0/24"]))
        both.admit(gatewayB, Push())
        let planA = try both.plan(a)
        #expect(planA.crossLease?.newProtections.map(\.holder) == [gatewayB.id])
        #expect(planA.crossLease?.newProtections.map(\.references) == [[gatewayB.id, a.id]])
    }

    @Test("holder rules: a shared gateway is held by the earliest owner and moves to the next on release")
    func sharedGatewayHolder() throws {
        let sharedA = F.Lease.number(1, gateway: "203.0.113.10"), sharedB = F.Lease.number(2, gateway: "203.0.113.10")
        var net = F.Network()
        try net.connect(sharedA, Push(v6: ["2001:db8:a::/48"]))
        try net.connect(sharedB, Push(v6: ["2001:db8:b::/48"]))
        let plan = try net.connect(c, Push(v4: ["203.0.113.0/24"]))
        #expect(plan.crossLease?.newProtections.map(\.holder) == [sharedA.id])
        #expect(plan.crossLease?.newProtections.map(\.references) == [[sharedA.id, sharedB.id]])
        let release = try net.release(sharedA)
        #expect(release.transfers.map(\.to) == [sharedB.id] && release.deletions.isEmpty)
        #expect(net.view.protections.map(\.holder) == [sharedB.id])
    }

    @Test("holder rules: a resolver protection is held by the earliest covering lease; release moves it to the next in connection order")
    func resolverHolder() throws {
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        try net.connect(b, Push(v4: ["203.0.113.0/25"]))
        try net.connect(c, Push(v4: ["203.0.113.0/26"]))
        #expect(net.view.protections.map(\.holder) == [a.id])
        #expect(net.view.protections.map(\.references) == [[a.id, b.id, c.id]])
        let release = try net.release(a)
        #expect(release.transfers.map(\.to) == [b.id])
        #expect(net.view.protections.map(\.references) == [[b.id, c.id]])
    }

    @Test("caps count referenced protections: this lease's own, and an earlier lease's gateway protection against that lease")
    func capCountsProtections() throws {
        let gatewayA = F.Lease.number(1, gateway: "203.0.113.10")
        let push = Push(v4: ["203.0.113.0/24", "198.51.100.0/25", "198.51.100.128/25"])
        // Own gateway: route plus protection fill a cap of 2.
        var own = F.Network()
        own.admit(gatewayA, push)
        let capped = try own.plan(gatewayA, cap: 2)
        #expect(capped.tunnelRoutes == [link("203.0.113.0/24", gatewayA)])
        #expect(capped.skipped == ["198.51.100.0/25", "198.51.100.128/25"].map { .init(prefix: F.prefix($0), reason: .overCap) })
        #expect(capped.crossLease?.routeCount == 2)
        // The single-lease plan counts tunnel routes only.
        let (single, _) = try CrossLeaseLegacyCase(name: "", push: push, gateway: "203.0.113.10").inputs()
        #expect(try RouteSlicePlan.make(single, maximumTunnelRoutes: 2).tunnelRoutes.count == 2)

        // An earlier lease at its cap: B's route covering A's gateway would
        // push A over, so it is skipped; B's next route still fits.
        var net = F.Network()
        try net.connect(gatewayA, Push(v6: ["2001:db8:a::/48", "2001:db8:b::/48"]), cap: 2)
        net.admit(b, Push(v4: ["203.0.113.0/24", "198.51.100.0/24"]))
        let planB = try net.plan(b, cap: 2)
        #expect(planB.tunnelRoutes == [link("198.51.100.0/24", b)])
        #expect(planB.skipped == [.init(prefix: F.prefix("203.0.113.0/24"), reason: .overCap)])
        #expect(planB.protections.isEmpty)
    }

    @Test("a lease's DNS server route is charged to its cap and the helper count, and is never planned as an include")
    func dnsServerRouteCounts() throws {
        var net = F.Network()
        net.admit(b, Push(v4: ["198.51.100.0/24", "203.0.113.0/24"]))
        let host = link("203.0.113.53/32", b)
        let free = try net.plan(b, cap: 2)
        #expect(free.tunnelRoutes.count == 2 && free.crossLease?.routeCount == 2 && free.crossLease?.helperRouteCount == 2)
        net.view.tunnelRoutes.append(.init(owner: b.id, route: host, dnsServer: true))
        let capped = try net.plan(b, cap: 2)
        #expect(capped.tunnelRoutes.count == 1 && !capped.tunnelRoutes.contains(host))
        #expect(capped.skipped.map(\.reason) == [.overCap])
        #expect(capped.crossLease?.routeCount == 2 && capped.crossLease?.helperRouteCount == 2)
    }

    @Test("a release keeps a remaining lease's DNS server route and still plans its takeover; the same row unmarked is refused",
          arguments: [true, false])
    func takeoverBesideDNSServerRoute(marked: Bool) throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["198.51.100.0/24"]))
        try net.connect(b, Push(v4: ["198.51.100.0/24", "203.0.113.0/24"]))
        let host = link("203.0.113.53/32", b)
        net.view.tunnelRoutes.append(.init(owner: b.id, route: host, dnsServer: marked))
        let plan = try RouteReleasePlan.make(try net.releaseInput(a))
        let takeover = try #require(plan.takeovers.first { $0.leaseID == b.id })
        switch takeover.outcome {
        case .added(let added): #expect(marked && !added.plan.tunnelRoutes.contains(host)
                                        && added.plan.tunnelRoutes.contains(link("198.51.100.0/24", b)))
        case .refused(let refusal): #expect(!marked && refusal == .wouldRemove([host.prefix]))
        default: Issue.record("unexpected outcome \(takeover.outcome)")
        }
    }

    @Test("the helper-wide bound refuses a new lease and skips the excess of a takeover", arguments: [false, true])
    func helperWideBound(ipv6Routes: Bool) throws {
        let owners = (2...5).map { F.Lease.number($0) }
        var view = RouteSlicePlan.OwnershipView.empty
        for index in 0..<(RouteSlicePlan.maximumHelperRoutes - 1) {
            let owner = owners[index / RouteSlicePlan.maximumTunnelRoutes]
            view.tunnelRoutes.append(.init(owner: owner.id, route: link("2001:db8:\(String(0x1000 + index, radix: 16))::/48", owner)))
        }
        var net = F.Network()
        net.leases = owners + [a]
        net.connected = owners
        net.view = view
        let prefixes = ipv6Routes ? ["2001:db8:a::/48", "2001:db8:b::/48"] : ["198.51.100.0/24", "203.0.113.0/24"]
        net.admit(a, ipv6Routes ? Push(v6: prefixes) : Push(v4: prefixes))
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try net.plan(a) }
        let skipped = try net.plan(a, helperRouteLimit: .skip)
        #expect(skipped.tunnelRoutes == [link(prefixes[0], a)])
        #expect(skipped.skipped == [.init(prefix: F.prefix(prefixes[1]), reason: .overCap)])
        #expect(skipped.crossLease?.helperRouteCount == RouteSlicePlan.maximumHelperRoutes)
    }

    @Test("pushed excludes stay per lease: one lease's exclude never alters another lease's routes or owner",
          arguments: [Push(v4: ["198.51.100.0/24"], v4Exclude: ["198.51.100.7/32"]), Push(v6: ["2001:db8:1::/48"], v6Exclude: ["2001:db8:1::7/128"])])
    func excludeIsolation(excluding: CrossLeaseFixture.Push) throws {
        let v6 = !excluding.v6.isEmpty
        let covering = v6 ? "2001:db8:1::/48" : "198.51.100.0/24"
        var net = F.Network()
        let planA = try net.connect(a, v6 ? Push(v6: [covering]) : Push(v4: [covering]))
        // B excludes a host inside A's prefix: its fragments nest inside A's
        // route, none equals it, and A keeps it.
        let planB = try net.connect(b, excluding)
        #expect(planB.crossLease?.skipped == [] && planB.tunnelRoutes.count == (v6 ? 128 : 32) - (v6 ? 48 : 24))
        #expect(net.installed(a) == [F.prefix(covering)])
        #expect(try withoutCrossLease(net.plan(a)) == withoutCrossLease(planA))
        // A's own exclude leaves the excluded half free for B.
        var other = F.Network()
        let half = v6 ? "2001:db8:1:8000::/49" : "198.51.100.128/25"
        try other.connect(a, v6 ? Push(v6: [covering], v6Exclude: [half]) : Push(v4: [covering], v4Exclude: [half]))
        let planHalf = try other.connect(b, v6 ? Push(v6: [half]) : Push(v4: [half]))
        #expect(planHalf.tunnelRoutes == [link(half, b)])
        let release = try other.release(a)
        #expect(release.takeovers.map(\.leaseID) == [b.id])
        guard case .unchanged(let replan) = release.takeovers.first?.outcome else { Issue.record("B changed"); return }
        #expect(replan.tunnelRoutes == [link(half, b)])
    }

    @Test("an earlier lease's route covering a gateway that cannot be protected is reported, never withdrawn")
    func unprotectedOtherRoute() throws {
        var net = F.Network()
        net.baseRows = [F.defaultV6]
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        let gatewayB = F.Lease.number(2, gateway: "203.0.113.60")
        net.admit(gatewayB, Push(v6: ["2001:db8:b::/48"]))
        let plan = try net.plan(gatewayB)
        #expect(plan.crossLease?.unprotectedOtherRoutes == [.init(owner: a.id, route: link("203.0.113.0/24", a))])
        #expect(plan.tunnelRoutes == [link("2001:db8:b::/48", gatewayB)])
    }

    @Test("a shared protection whose underlying next hop changed is named for re-pointing, not shared or duplicated")
    func repointDetected() throws {
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        net.baseRows[0] = KernelRoute(prefix: F.prefix("0.0.0.0/0"), gateway: .address(F.address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                                      flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
        net.admit(b, Push(v4: ["203.0.113.0/25"]))
        let cross = try #require(try net.plan(b).crossLease)
        #expect(cross.sharedProtections.isEmpty && cross.newProtections.isEmpty)
        #expect(cross.repoints == [.init(current: protection("203.0.113.53/32", via: "192.0.2.1", phase: .applied),
                                         target: protection("203.0.113.53/32", via: "192.0.2.254"), holder: a.id, references: [a.id, b.id])])
    }

    @Test("an inconsistent or oversized context is refused before any scan")
    func contextRefusals() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["198.51.100.0/24"]))
        net.admit(b, Push(v4: ["203.0.113.0/24"]))
        var input = try net.input(for: b)
        func refused(_ context: RouteSlicePlan.CrossLeaseContext) -> RouteSlicePlan.Refusal? {
            input.crossLease = context
            do { _ = try RouteSlicePlan.make(input); return nil } catch { return error }
        }
        let view = net.view
        let live = net.leases.map(\.live)
        #expect(refused(.init(leases: [a.live], ownership: view)) == .invalidInput)                      // planned lease missing
        #expect(refused(.init(leases: live + [b.live], ownership: view)) == .invalidInput)               // duplicate lease
        #expect(refused(.init(leases: [b.live], ownership: view)) == .invalidInput)                      // unknown owner
        var wrongTunnel = view
        wrongTunnel.tunnelRoutes = [.init(owner: a.id, route: link("198.51.100.0/24", b))]
        #expect(refused(.init(leases: live, ownership: wrongTunnel)) == .invalidInput)                   // A's route on B's tunnel
        var unjournaled = view
        unjournaled.protections = [.init(holder: a.id, record: protection("203.0.113.9/32", via: "192.0.2.1", phase: .applied), references: [a.id])]
        #expect(refused(.init(leases: live, ownership: unjournaled)) == .invalidInput)
        let many = (0..<(RouteSlicePlan.maximumLiveLeases + 1)).map { F.Lease.number(10 + $0).live }
        #expect(refused(.init(leases: many, ownership: .empty)) == .limitExceeded)
        #expect(refused(.init(leases: live, ownership: view)) == nil)
    }
}
