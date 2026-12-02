import Darwin
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M2 step 2: the pure release plan (transfer, delete, take over, add only).

private typealias F = CrossLeaseFixture
private typealias Push = CrossLeaseFixture.Push
private let a = F.Lease.number(1), b = F.Lease.number(2), c = F.Lease.number(3)

private func link(_ prefix: String, _ lease: F.Lease) -> RouteRequest {
    RouteRequest(prefix: F.prefix(prefix), gateway: .link(index: lease.tunnel), interfaceIndex: lease.tunnel, scoped: false)
}

private func push(_ prefixes: [String]) -> Push {
    prefixes.first?.contains(":") == true ? Push(v6: prefixes) : Push(v4: prefixes)
}

/// Overlapping pushes for three leases, per family.
private let overlapping: [[[String]]] = [
    [["198.51.100.0/24", "203.0.113.0/24"], ["198.51.100.0/24", "203.0.113.0/25"], ["203.0.113.0/24", "198.51.100.0/25", "198.51.100.0/24"]],
    [["2001:db8:1::/48", "2001:db8:2::/48"], ["2001:db8:1::/48", "2001:db8:2::/49"], ["2001:db8:2::/48", "2001:db8:1::/49", "2001:db8:1::/48"]],
]

private func permutations<T>(_ values: [T]) -> [[T]] {
    guard values.count > 1 else { return [values] }
    return values.indices.flatMap { index -> [[T]] in
        var rest = values
        let first = rest.remove(at: index)
        return permutations(rest).map { [first] + $0 }
    }
}

@Suite("Route slice: release plan")
struct RouteReleasePlanTests {
    @Test("release is monotone: in every release order, each remaining lease only gains routes and no takeover is refused",
          arguments: overlapping)
    func monotoneRelease(pushes: [[String]]) throws {
        let leases = [a, b, c]
        for order in permutations(leases) {
            var net = F.Network()
            net.resolvers = [F.address(pushes[0][0].contains(":") ? "2001:db8:2::53" : "203.0.113.53")]
            for (lease, prefixes) in zip(leases, pushes) { try net.connect(lease, push(prefixes)) }
            for releasing in order {
                let before = Dictionary(uniqueKeysWithValues: net.connected.map { ($0.id, Set(net.installed($0))) })
                let kept = net.view.tunnelRoutes.filter { $0.owner != releasing.id }
                let plan = try net.release(releasing)
                for lease in net.connected {
                    #expect(Set(net.installed(lease)).isSuperset(of: before[lease.id]!), "\(order.map(\.tunnel)) releasing \(releasing.tunnel)")
                }
                #expect(!plan.takeovers.contains { if case .refused = $0.outcome { true } else { false } })
                // The adopted table equals the old one minus the released
                // lease, plus exactly the planned additions.
                let added = plan.takeovers.flatMap { takeover -> [RouteSlicePlan.OwnedTunnelRoute] in
                    guard case .added(let t) = takeover.outcome else { return [] }
                    return t.additions.map { .init(owner: takeover.leaseID, route: $0) }
                }
                #expect(plan.ownership.tunnelRoutes == kept + added)
                #expect(Set(plan.ownership.tunnelRoutes.map(\.route.prefix)).count == plan.ownership.tunnelRoutes.count)
            }
            #expect(net.view.tunnelRoutes.isEmpty && net.view.protections.isEmpty)
        }
    }

    @Test("a takeover that would drop an installed route is refused for that lease; its state is kept and nothing ends")
    func refusedTakeover() throws {
        var net = F.Network()
        try net.connect(a, push(["198.51.100.0/24"]))
        try net.connect(b, push(["198.51.100.0/24", "203.0.113.0/24"]))
        // B's installed route is now inside a connected network: a re-plan
        // would skip it, which a release may never do.
        net.lans = [F.prefix("203.0.113.0/24")]
        let plan = try net.release(a)
        #expect(plan.takeovers.map(\.outcome) == [.refused(.wouldRemove([F.prefix("203.0.113.0/24")]))])
        #expect(net.view.tunnelRoutes == [.init(owner: b.id, route: link("203.0.113.0/24", b))])
    }

    @Test("a takeover beyond a lease's cap adds what fits and skips the rest as overCap", arguments: [false, true])
    func takeoverOverCap(ipv6: Bool) throws {
        let p = ipv6 ? ["2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:3::/48"] : ["198.51.100.0/25", "198.51.100.128/25", "203.0.113.0/24"]
        var net = F.Network()
        try net.connect(a, push([p[0], p[1]]))
        try net.connect(b, push([p[0], p[1], p[2]]), cap: 2)
        #expect(net.installed(b) == [F.prefix(p[2])])
        let plan = try RouteReleasePlan.make(try net.releaseInput(a), maximumTunnelRoutes: 2)
        guard case .added(let takeover) = try #require(plan.takeovers.first).outcome else { Issue.record("no takeover"); return }
        #expect(takeover.additions == [link(p[0], b)])
        #expect(takeover.plan.skipped == [.init(prefix: F.prefix(p[1]), reason: .overCap)])
    }

    @Test("takeovers run in connection order against the table earlier takeovers leave", arguments: [false, true])
    func connectionOrder(ipv6: Bool) throws {
        let p = ipv6 ? "2001:db8:1::/48" : "198.51.100.0/24"
        var net = F.Network()
        try net.connect(a, push([p]))
        try net.connect(b, push([p]))
        try net.connect(c, push([p]))
        let plan = try net.release(a)
        guard case .added(let takeover) = try #require(plan.takeovers.first).outcome else { Issue.record("B took nothing"); return }
        #expect(plan.takeovers.map(\.leaseID) == [b.id, c.id] && takeover.additions == [link(p, b)])
        guard case .unchanged = plan.takeovers.last?.outcome else { Issue.record("C changed"); return }
        // C's re-plan assumed B's takeover applied.
        #expect(plan.takeovers.last?.assumes.tunnelRoutes == [.init(owner: b.id, route: link(p, b))])
        try net.release(b)
        #expect(net.view.tunnelRoutes == [.init(owner: c.id, route: link(p, c))])
    }

    @Test("a later lease's re-plan sees an earlier takeover's addition as installed and covering")
    func takeoverAdditionCovers() throws {
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(a, push(["203.0.113.0/24"]))
        try net.connect(b, push(["203.0.113.0/24"]))
        try net.connect(c, push(["203.0.113.0/25"]))
        let plan = try net.release(a)
        guard case .added = try #require(plan.takeovers.first).outcome,
              case .unchanged(let replanC) = try #require(plan.takeovers.last).outcome else { Issue.record("unexpected outcomes"); return }
        #expect(replanC.crossLease?.sharedProtections.map(\.references) == [[b.id, c.id]])
        #expect(net.view.protections.map { Set($0.references) } == [[b.id, c.id]])
    }

    @Test("a protection only the released lease needed is deleted, whoever holds it; one another lease needs is kept")
    func reconciliation() throws {
        // C's gateway is covered only by A's route: the record lives under C.
        let gatewayC = F.Lease.number(3, gateway: "203.0.113.10")
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(gatewayC, push(["2001:db8:c::/48"]))
        try net.connect(a, push(["203.0.113.0/24"]))
        try net.connect(b, push(["203.0.113.32/27"]))
        #expect(Set(net.view.protections.map(\.holder)) == [gatewayC.id, a.id])
        let plan = try net.release(a)
        #expect(plan.deletions.map(\.record.destination) == ["203.0.113.10/32"] && plan.deletions.map(\.holder) == [gatewayC.id])
        #expect(plan.transfers.map(\.record.destination) == ["203.0.113.53/32"] && plan.transfers.map(\.to) == [b.id])
        #expect(net.view.protections.map(\.record.destination) == ["203.0.113.53/32"])
    }

    @Test("a protection a surviving route still covers is kept, never deleted, when its next hop is missing or ambiguous",
          arguments: [false, true])
    func unresolvedNextHopKeepsRecord(ambiguous: Bool) throws {
        // Resolver protection held by A, covered by B too; C's gateway
        // protection is held by C and covered by B.
        let gatewayC = F.Lease.number(3, gateway: "203.0.113.10")
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(gatewayC, push(["2001:db8:c::/48"]))
        try net.connect(a, push(["203.0.113.0/24"]))
        try net.connect(b, push(["203.0.113.0/25"]))
        let before = net.view.protections
        #expect(Set(before.map(\.record.destination)) == ["203.0.113.53/32", "203.0.113.10/32"])
        if ambiguous {
            // Two equal-best rows for both addresses: no single selection.
            for interface: UInt32 in [4, 5] {
                net.baseRows.append(KernelRoute(prefix: F.prefix("203.0.113.0/26"), gateway: .address(F.address("192.0.2.\(interface)"), scope: 0),
                                                interfaceIndex: interface, flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC)))
            }
        } else {
            net.baseRows.removeAll { $0 == F.defaultV4 }
        }
        let plan = try net.release(a)
        #expect(plan.deletions.isEmpty && plan.repoints.isEmpty && plan.installs.isEmpty)
        #expect(plan.cleanupPending)
        #expect(Set(plan.pending.map(\.retained.record.destination)) == Set(before.map(\.record.destination)))
        #expect(plan.pending.allSatisfy { $0.reason == .unresolvedNextHop })
        #expect(plan.transfers == [.init(record: try #require(before.first { $0.holder == a.id }).record, from: a.id, to: b.id)])
        #expect(Set(net.view.protections.map(\.record.key)) == Set(before.map(\.record.key)) && net.view.protections.allSatisfy { p in before.contains { $0.record == p.record } })
        #expect(Set(net.view.protections.map(\.holder)) == [b.id, gatewayC.id])
        // Pending protections defer every takeover; B keeps its state.
        #expect(plan.takeovers.map(\.outcome) == [.deferred(.releaseCleanupPending), .deferred(.releaseCleanupPending)])
        #expect(net.installed(b) == [F.prefix("203.0.113.0/25")])
    }

    @Test("a mismatched but forwarding covering row on a surviving tunnel keeps the protections it may capture and deletes nothing")
    func unownedTunnelCoverageKeepsRecords() throws {
        let gatewayC = F.Lease.number(3, gateway: "203.0.113.10")
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(gatewayC, push(["2001:db8:c::/48"]))
        try net.connect(a, push(["203.0.113.0/24"]))   // holds the resolver protection
        try net.connect(b, push(["203.0.113.0/25"]))   // covers both targets
        let before = net.view.protections
        // B's covering row stays on B's tunnel but no longer matches what the
        // helper wrote (here: the protocol marker is gone).
        let route = link("203.0.113.0/25", b)
        net.missingRows = [route]
        net.baseRows.append(KernelRoute(prefix: route.prefix, gateway: .link(index: b.tunnel), interfaceIndex: b.tunnel,
                                        flags: UInt32(RTF_UP | RTF_STATIC)))
        let plan = try net.release(a)
        #expect(plan.deletions.isEmpty && plan.cleanupPending)
        #expect(Set(plan.pending.map(\.retained.record.destination)) == ["203.0.113.10/32", "203.0.113.53/32"])
        #expect(plan.pending.allSatisfy { $0.reason == .unownedTunnelCoverage })
        #expect(plan.transfers.map(\.record.destination) == ["203.0.113.53/32"] && plan.transfers.map(\.to) == [b.id])
        #expect(Set(net.view.protections.map(\.record.destination)) == Set(before.map(\.record.destination)))
        // Pending protections defer every takeover; the row is no proof of
        // B's ownership and B's state is kept.
        #expect(plan.takeovers.allSatisfy { $0.outcome == .deferred(.releaseCleanupPending) } && plan.takeovers.count == 2)
        #expect(net.installed(b) == [route.prefix])
    }

    @Test("holder fallbacks for a record kept on possible coverage: the earliest live lease, or the releasing engine when none is left",
          arguments: [false, true])
    func possibleCoverageHolderFallbacks(ipv6: Bool) throws {
        let covering = ipv6 ? "2001:db8:53::/48" : "203.0.113.0/24"
        let resolver = F.address(ipv6 ? "2001:db8:53::53" : "203.0.113.53")
        let destination = "\(resolver.rawValue)/\(resolver.bitWidth)"
        // A retained helper tunnel no live lease owns, with a row covering the resolver.
        let stale: UInt32 = 50
        let staleRow = KernelRoute(prefix: F.prefix(covering), gateway: .link(index: stale), interfaceIndex: stale,
                                   flags: UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1))
        func release(_ net: F.Network) throws -> RouteReleasePlan.Plan {
            let input = try net.releaseInput(a)
            return try RouteReleasePlan.make(.init(
                releasing: input.releasing, releasedTunnelIndex: input.releasedTunnelIndex, leases: input.leases, ownership: input.ownership,
                remaining: input.remaining, helperTunnelInterfaces: input.helperTunnelInterfaces.union([stale]),
                helperTunnelHosts: input.helperTunnelHosts, localNetworks: input.localNetworks, systemResolvers: input.systemResolvers,
                kernelRoutes: (input.kernelRoutes ?? []) + [staleRow], journaledProtections: input.journaledProtections))
        }
        var net = F.Network()
        net.resolvers = [resolver]
        try net.connect(a, ipv6 ? Push(v6: [covering]) : Push(v4: [covering]))
        #expect(net.view.protections.map(\.holder) == [a.id])

        // (b) No live lease left: the record stays under the releasing engine.
        let alone = try release(net)
        #expect(alone.deletions.isEmpty && alone.transfers.isEmpty)
        #expect(alone.pending.map(\.reason) == [.unownedTunnelCoverage])
        #expect(alone.pending.map(\.retained.record.destination) == [destination] && alone.pending.map(\.retained.holder) == [a.id])

        // (a) No lease owns the covering row's tunnel and no gateway matches:
        // the earliest live lease (B, connected; C still connecting) holds it.
        try net.connect(b, Push(v6: ["2001:db8:b::/48"]))
        net.admit(c, Push())
        let earliest = try release(net)
        #expect(earliest.deletions.isEmpty)
        #expect(earliest.transfers == [.init(record: net.view.protections[0].record, from: a.id, to: b.id)])
        #expect(earliest.pending.map(\.retained.holder) == [b.id] && earliest.pending.map(\.reason) == [.unownedTunnelCoverage])
    }

    @Test("pending protections defer every takeover, so none can re-point or add around a pending record", arguments: [false, true])
    func pendingDefersTakeovers(ipv6: Bool) throws {
        let covering = ipv6 ? "2001:db8:53::/48" : "203.0.113.0/24"
        let resolver = F.address(ipv6 ? "2001:db8:53::53" : "203.0.113.53")
        // Inside B's prefix but not its key, so B could still take it over.
        let narrow = ipv6 ? "2001:db8:53::/64" : "203.0.113.48/28"
        let stale: UInt32 = 50
        var net = F.Network()
        net.resolvers = [resolver]
        try net.connect(a, push([covering]))
        try net.connect(b, push([covering]))   // skipped: owned by A
        // The underlying route changes, and a retained helper tunnel row
        // covers the resolver: the record is kept pending after A releases.
        let changed = ipv6
            ? KernelRoute(prefix: F.prefix("::/0"), gateway: .address(F.address("fe80::2"), scope: 4), interfaceIndex: 4,
                          flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
            : KernelRoute(prefix: F.prefix("0.0.0.0/0"), gateway: .address(F.address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                          flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
        net.baseRows = [ipv6 ? F.defaultV4 : changed, ipv6 ? changed : F.defaultV6]
        let input = try net.releaseInput(a)
        let plan = try RouteReleasePlan.make(.init(
            releasing: input.releasing, releasedTunnelIndex: input.releasedTunnelIndex, leases: input.leases, ownership: input.ownership,
            remaining: input.remaining, helperTunnelInterfaces: input.helperTunnelInterfaces.union([stale]),
            helperTunnelHosts: input.helperTunnelHosts, localNetworks: input.localNetworks, systemResolvers: input.systemResolvers,
            kernelRoutes: (input.kernelRoutes ?? []) + [KernelRoute(prefix: F.prefix(narrow), gateway: .link(index: stale), interfaceIndex: stale,
                                                                    flags: UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1))],
            journaledProtections: input.journaledProtections))
        #expect(plan.pending.map(\.reason) == [.unownedTunnelCoverage] && plan.deletions.isEmpty)
        // Without the deferral B would take the prefix over and re-point the
        // pending record to the new next hop.
        #expect(plan.takeovers == [.init(leaseID: b.id, outcome: .deferred(.releaseCleanupPending), assumes: plan.ownership)])
        #expect(plan.repoints.isEmpty && plan.installs.isEmpty)
        #expect(plan.ownership.tunnelRoutes.isEmpty && plan.ownership.protections.map(\.record) == input.ownership.protections.map(\.record))
    }

    @Test("a replacement covering row on a physical interface is not tunnel coverage: the protection is deleted")
    func physicalReplacementDeletes() throws {
        let gatewayC = F.Lease.number(3, gateway: "203.0.113.10")
        var net = F.Network()
        try net.connect(gatewayC, push(["2001:db8:c::/48"]))
        try net.connect(a, push(["203.0.113.0/24"]))
        try net.connect(b, push(["203.0.113.0/25"]))
        let route = link("203.0.113.0/25", b)
        net.missingRows = [route]
        net.baseRows.append(KernelRoute(prefix: route.prefix, gateway: .address(F.address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                                        flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC)))
        let plan = try net.release(a)
        #expect(plan.deletions.map(\.record.destination) == ["203.0.113.10/32"] && plan.pending.isEmpty)
    }

    @Test("a stale owner entry is no evidence of coverage: a protection only it would need is deleted")
    func staleEntryDoesNotCover() throws {
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(a, push(["203.0.113.0/24"]))
        try net.connect(b, push(["203.0.113.0/25"]))
        net.missingRows = [link("203.0.113.0/25", b)]
        let plan = try net.release(a)
        #expect(plan.deletions.map(\.record.destination) == ["203.0.113.53/32"] && plan.pending.isEmpty)
    }

    @Test("a freed prefix that still cannot be added reports its current reason in an unchanged takeover",
          arguments: [false, true])
    func unchangedKeepsReasons(ipv6: Bool) throws {
        let freed = ipv6 ? "2001:db8:1::/48" : "198.51.100.0/24", own = ipv6 ? "2001:db8:2::/48" : "203.0.113.0/24"
        // Over the cap.
        var capped = F.Network()
        try capped.connect(a, push([freed]))
        try capped.connect(b, push([own, freed]), cap: 1)
        let overCap = try RouteReleasePlan.make(try capped.releaseInput(a), maximumTunnelRoutes: 1)
        guard case .unchanged(let replan) = try #require(overCap.takeovers.first).outcome else { Issue.record("B changed"); return }
        #expect(replan.skipped == [.init(prefix: F.prefix(freed), reason: .overCap)] && replan.crossLease?.skipped == [])
        // Held by a foreign row once A's route is gone.
        var held = F.Network()
        try held.connect(a, push([freed]))
        try held.connect(b, push([own, freed]))
        held.baseRows.append(KernelRoute(prefix: F.prefix(freed), gateway: .address(F.address(ipv6 ? "2001:db8:ffff::fe" : "192.0.2.254"), scope: 0),
                                         interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC)))
        // The foreign row appears after A connected; A's own row is gone with its interface.
        let release = try RouteReleasePlan.make(try held.releaseInput(a))
        guard case .unchanged(let foreign) = try #require(release.takeovers.first).outcome else { Issue.record("B changed"); return }
        #expect(foreign.crossLease?.skipped == [.init(prefix: F.prefix(freed), reason: .foreignRoute)])
    }

    @Test("unknown reads, a still-present released interface and inconsistent leases refuse the whole release")
    func refusals() throws {
        var net = F.Network()
        try net.connect(a, push(["198.51.100.0/24"]))
        try net.connect(b, push(["203.0.113.0/24"]))
        let good = try net.releaseInput(a)
        func refusal(_ input: RouteReleasePlan.Input) -> RouteReleasePlan.Refusal? {
            do { _ = try RouteReleasePlan.make(input); return nil } catch { return error }
        }
        #expect(refusal(good) == nil)
        let present = RouteReleasePlan.Input(
            releasing: good.releasing, releasedTunnelIndex: good.releasedTunnelIndex, leases: good.leases, ownership: good.ownership,
            remaining: good.remaining, helperTunnelInterfaces: good.helperTunnelInterfaces, helperTunnelHosts: good.helperTunnelHosts,
            localNetworks: good.localNetworks, systemResolvers: good.systemResolvers,
            kernelRoutes: (good.kernelRoutes ?? []) + [F.tunnelRow(link("198.51.100.0/24", a))], journaledProtections: good.journaledProtections)
        #expect(refusal(present) == .releaseIncomplete)
        let reordered = RouteReleasePlan.Input(
            releasing: good.releasing, releasedTunnelIndex: good.releasedTunnelIndex, leases: good.leases, ownership: good.ownership,
            remaining: good.remaining + good.remaining, helperTunnelInterfaces: good.helperTunnelInterfaces, helperTunnelHosts: good.helperTunnelHosts,
            localNetworks: good.localNetworks, systemResolvers: good.systemResolvers, kernelRoutes: good.kernelRoutes,
            journaledProtections: good.journaledProtections)
        #expect(refusal(reordered) == .invalidInput)
        let unknown = RouteReleasePlan.Input(
            releasing: c.id, releasedTunnelIndex: c.tunnel, leases: good.leases, ownership: good.ownership, remaining: good.remaining,
            helperTunnelInterfaces: good.helperTunnelInterfaces, helperTunnelHosts: good.helperTunnelHosts, localNetworks: good.localNetworks,
            systemResolvers: good.systemResolvers, kernelRoutes: good.kernelRoutes, journaledProtections: good.journaledProtections)
        #expect(refusal(unknown) == .invalidInput)
        let blind = RouteReleasePlan.Input(
            releasing: good.releasing, releasedTunnelIndex: good.releasedTunnelIndex, leases: good.leases, ownership: good.ownership,
            remaining: good.remaining, helperTunnelInterfaces: good.helperTunnelInterfaces, helperTunnelHosts: good.helperTunnelHosts,
            localNetworks: good.localNetworks, systemResolvers: good.systemResolvers, kernelRoutes: nil,
            journaledProtections: good.journaledProtections)
        #expect(refusal(blind) == .routesUnknown)
    }
}

// MARK: Differential against the requested-claims reference model

/// One ordered sequence of connects and releases on a permissive table (no
/// LAN, special, foreign or protection skips), with the prefixes each lease
/// claims after its own preprocessing, written out by hand.
struct ClaimsScenario: CustomTestStringConvertible, Sendable {
    enum Step: Sendable { case connect(Int), release(Int) }
    /// What the scenario exists to exercise, asserted as observed.
    enum Behaviour: Sendable { case identical, nested, takeover, duplicateWithinLease }

    let name: String
    let pushes: [Int: CrossLeaseFixture.Push]
    let claims: [Int: [String]]
    let steps: [Step]
    let exercises: Set<Behaviour>
    var testDescription: String { name }
}

private func scenarios(ipv6: Bool) -> [ClaimsScenario] {
    let p = ipv6 ? "2001:db8:1::/48" : "198.51.100.0/24"
    let q = ipv6 ? "2001:db8:2::/48" : "203.0.113.0/24"
    let inner = ipv6 ? "2001:db8:1::/49" : "198.51.100.0/25"
    let pair = ipv6 ? "2001:db8:2::/47" : "198.51.100.0/24"
    let lower = ipv6 ? "2001:db8:2::/48" : "198.51.100.0/25"
    let fragment = ipv6 ? "2001:db8:3::/48" : "198.51.100.128/25"
    func pushing(_ prefixes: [String], excluding: [String] = []) -> Push {
        ipv6 ? Push(v6: prefixes, v6Exclude: excluding) : Push(v4: prefixes, v4Exclude: excluding)
    }
    let family = ipv6 ? "IPv6" : "IPv4"
    return [
        .init(name: "\(family): identical prefix", pushes: [1: pushing([p]), 2: pushing([p, q])], claims: [1: [p], 2: [p, q]],
              steps: [.connect(1), .connect(2)], exercises: [.identical]),
        .init(name: "\(family): identical prefix, three leases, release first then middle",
              pushes: [1: pushing([p]), 2: pushing([p]), 3: pushing([p])], claims: [1: [p], 2: [p], 3: [p]],
              steps: [.connect(1), .connect(2), .connect(3), .release(1), .release(2)], exercises: [.identical, .takeover]),
        .init(name: "\(family): nested prefixes are both kept", pushes: [1: pushing([p]), 2: pushing([inner])], claims: [1: [p], 2: [inner]],
              steps: [.connect(1), .connect(2), .release(1)], exercises: [.nested]),
        .init(name: "\(family): release of a middle owner", pushes: [1: pushing([q]), 2: pushing([p]), 3: pushing([p, q])],
              claims: [1: [q], 2: [p], 3: [p, q]], steps: [.connect(1), .connect(2), .connect(3), .release(2)], exercises: [.identical, .takeover]),
        .init(name: "\(family): duplicate fragment within one lease",
              pushes: [1: pushing([pair, fragment], excluding: [lower]), 2: pushing([fragment])],
              claims: [1: [fragment, fragment], 2: [fragment]], steps: [.connect(1), .connect(2), .release(1)],
              exercises: [.duplicateWithinLease, .identical, .takeover]),
        .init(name: "\(family): a subtraction fragment in one lease is an original include in another",
              pushes: [1: pushing([fragment]), 2: pushing([pair], excluding: [lower])], claims: [1: [fragment], 2: [fragment]],
              steps: [.connect(2), .connect(1), .release(2)], exercises: [.identical, .takeover]),
    ]
}

@Suite("Route slice: cross-lease selection equals requested claims")
struct RouteSliceClaimsDifferentialTests {
    @Test("installed prefixes and owner skips equal the reference selections after every connect and release",
          arguments: scenarios(ipv6: false) + scenarios(ipv6: true))
    func differential(_ scenario: ClaimsScenario) throws {
        var net = F.Network()
        var observed: Set<ClaimsScenario.Behaviour> = []
        for step in scenario.steps {
            switch step {
            case .connect(let n): try net.connect(.number(n), scenario.pushes[n]!)
            case .release(let n):
                let plan = try net.release(.number(n))
                if plan.takeovers.contains(where: { if case .added = $0.outcome { true } else { false } }) { observed.insert(.takeover) }
            }
            let requests = net.connected.map { lease in
                let number = scenario.pushes.keys.first { F.Lease.number($0) == lease }!
                if Set(scenario.claims[number]!).count < scenario.claims[number]!.count { observed.insert(.duplicateWithinLease) }
                return RequestedPolicyClaims.Request(leaseID: lease.id, routes: scenario.claims[number]!.map(F.prefix), domains: [], searchDomains: [])
            }
            let reference = try RequestedPolicyClaims.resolve(requests, operationLimit: 100_000)
            #expect(reference.failure == nil)
            if !reference.nested.isEmpty { observed.insert(.nested) }
            for (lease, selection) in zip(net.connected, reference.selections) {
                #expect(selection.leaseID == lease.id)
                if !selection.routeConflicts.isEmpty { observed.insert(.identical) }
                #expect(Set(net.installed(lease)) == Set(selection.routes), "\(scenario.name), lease \(lease.tunnel)")
                // A fresh plan against the current table agrees too.
                let fresh = try net.plan(lease)
                #expect(Set(fresh.tunnelRoutes.map(\.prefix)) == Set(selection.routes))
                let owners = (fresh.crossLease?.skipped ?? []).compactMap { skip -> RequestedPolicyClaims.RouteConflict? in
                    guard case .ownedByOtherProfile(let owner) = skip.reason else { return nil }
                    return .init(prefix: skip.prefix, earlierLease: owner)
                }
                #expect(owners == selection.routeConflicts)
                #expect(fresh.crossLease?.skipped.count == owners.count)
            }
        }
        #expect(observed.isSuperset(of: scenario.exercises), "\(scenario.name): exercised \(observed)")
    }
}

// M2 step 4: the release's re-points are simulated as done, so a takeover
// planned after them shares the target instead of re-pointing again.

private func record(_ destination: String, via gateway: String) -> LeaseJournalSnapshot.ProtectionRoute {
    .init(destination: destination, gatewayKind: .address, gateway: gateway, gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: 4, scoped: false, phase: .applied)
}

@Suite("Route slice: release plan re-points")
struct RouteReleasePlanRepointTests {
    /// A holds the resolver's protection, B and C share it; then the
    /// physical default moves to another next hop of the same kind or to an
    /// on-link route.
    private func roamed(onLink: Bool) throws -> F.Network {
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        try net.connect(a, Push(v4: ["203.0.113.0/24", "198.51.100.0/24"]))
        try net.connect(b, Push(v4: ["203.0.113.0/25"]))
        try net.connect(c, Push(v4: ["198.51.100.0/24"]))
        net.baseRows[0] = onLink
            ? KernelRoute(prefix: F.prefix("0.0.0.0/0"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_STATIC))
            : KernelRoute(prefix: F.prefix("0.0.0.0/0"), gateway: .address(F.address("192.0.2.254"), scope: 0), interfaceIndex: 4,
                          flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
        return net
    }

    @Test("a retained record whose next hop changed is re-pointed under its new holder, and the takeovers assume the target")
    func sameKindSimulated() throws {
        var net = try roamed(onLink: false)
        let plan = try net.release(a)
        let target = record("203.0.113.53/32", via: "192.0.2.254")
        #expect(plan.transfers.map(\.to) == [b.id])
        #expect(plan.repoints.map(\.holder) == [b.id] && plan.repoints.map(\.applied) == [target])
        // C takes the freed prefix; no takeover plans the record again.
        let assumed = plan.takeovers.map { $0.assumes.protections.map(\.record) }
        #expect(assumed == [[target], [target]])
        for takeover in plan.takeovers {
            guard case .added(let added) = takeover.outcome else { continue }
            #expect(added.plan.crossLease?.repoints.isEmpty == true)
        }
        #expect(plan.takeovers.map(\.leaseID) == [b.id, c.id])
        #expect(plan.ownership.protections.map(\.record) == [target])
    }

    @Test("a gateway kind change is named but never simulated: the takeover whose installed route needs the record is refused")
    func kindChangeNotSimulated() throws {
        var net = try roamed(onLink: true)
        let plan = try net.release(a)
        let current = record("203.0.113.53/32", via: "192.0.2.1")
        #expect(plan.repoints.count == 1 && plan.repoints.allSatisfy(\.changesKind))
        let first = try #require(plan.takeovers.first)
        #expect(first.leaseID == b.id && first.assumes.protections.map(\.record) == [current])
        #expect(first.outcome == .refused(.plan(.invalidInput)))
    }

    @Test("with re-pointing off, nothing is simulated and the takeover needing the record is refused")
    func disabledNotSimulated() throws {
        var net = try roamed(onLink: false)
        net.repointsEnabled = false
        let plan = try net.release(a)
        let current = record("203.0.113.53/32", via: "192.0.2.1")
        #expect(plan.repoints.count == 1 && !plan.repoints[0].changesKind)
        #expect(plan.takeovers.first?.assumes.protections.map(\.record) == [current])
        #expect(plan.takeovers.first?.outcome == .refused(.plan(.invalidInput)))
    }

    /// The lane case `network-protection-repoint` adds its own underlying
    /// route with the production route table, so the row carries the
    /// helper's marker without any journal record. Ownership comes from the
    /// journal and the tunnel table, never from the marker: the row must
    /// still be the physical path a protection follows.
    @Test("a marked but unjournaled underlying route is still underlying: the connect and release re-point to its next hops")
    func markedUnjournaledUnderlying() throws {
        func underlying(via gateway: String, interface: UInt32) -> KernelRoute {
            KernelRoute(prefix: F.prefix("203.0.113.0/25"), gateway: .address(F.address(gateway), scope: 0), interfaceIndex: interface,
                        flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_PROTO1))
        }
        func protection(via gateway: String, interface: UInt32,
                        phase: LeaseJournalSnapshot.ProtectionRoute.Phase) -> LeaseJournalSnapshot.ProtectionRoute {
            .init(destination: "203.0.113.53/32", gatewayKind: .address, gateway: gateway, gatewayIndex: nil, gatewayScope: 0,
                  interfaceIndex: interface, scoped: false, phase: phase)
        }
        var net = F.Network()
        net.resolvers = [F.address("203.0.113.53")]
        net.baseRows.append(underlying(via: "198.51.100.1", interface: 5))
        let planA = try net.connect(a, Push(v4: ["203.0.113.0/26"]))
        // Not the default route's 192.0.2.1 on interface 4: the marked row is selected.
        #expect(planA.protections == [protection(via: "198.51.100.1", interface: 5, phase: .intent)])
        #expect(planA.crossLease?.newProtections.map(\.holder) == [a.id])

        // Connect re-point: the next hop moves on the same interface; A keeps holding it, B references it.
        net.baseRows[2] = underlying(via: "198.51.100.2", interface: 5)
        let planB = try net.connect(b, Push(v4: ["203.0.113.32/27"]))
        let cross = try #require(planB.crossLease)
        #expect(planB.protections.isEmpty && cross.newProtections.isEmpty && cross.sharedProtections.isEmpty)
        let connectTarget = protection(via: "198.51.100.2", interface: 5, phase: .applied)
        #expect(cross.repoints.map(\.current) == [protection(via: "198.51.100.1", interface: 5, phase: .applied)])
        #expect(cross.repoints.map(\.applied) == [connectTarget])
        #expect(cross.repoints.map(\.holder) == [a.id] && cross.repoints.map(\.references) == [[a.id, b.id]])
        #expect(cross.repoints.allSatisfy { $0.executable })
        // The section journals the verified target under the same holder.
        let repoint = try #require(cross.repoints.first)
        let index = try #require(net.view.protections.firstIndex { $0.record == repoint.current })
        net.view.protections[index] = .init(holder: repoint.holder, record: repoint.applied, references: repoint.references)

        // Release re-point: the next hop moves to another interface; the record transfers to B and follows it.
        net.baseRows[2] = underlying(via: "192.0.2.17", interface: 6)
        let release = try net.release(a)
        let releaseTarget = protection(via: "192.0.2.17", interface: 6, phase: .applied)
        #expect(release.transfers == [.init(record: connectTarget, from: a.id, to: b.id)])
        #expect(release.deletions.isEmpty && release.pending.isEmpty)
        #expect(release.repoints.map(\.current) == [connectTarget] && release.repoints.map(\.applied) == [releaseTarget])
        #expect(release.repoints.map(\.holder) == [b.id] && release.repoints.allSatisfy { $0.executable })
        #expect(release.ownership.protections.map(\.record) == [releaseTarget])
        #expect(release.ownership.protections.map(\.holder) == [b.id] && release.ownership.protections.map(\.references) == [[b.id]])
    }
}
