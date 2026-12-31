#if ZEOVPN_ROUTE_SLICE
import Darwin
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNHelperCore

// PRD #93: the app works out the installed routes from the gateway's lists and
// the helper's report. Here the helper's own plan says what they are, and the
// app's side sees only what the wire carries.

private typealias F = CrossLeaseFixture
private typealias Push = CrossLeaseFixture.Push
private let a = F.Lease.number(1), b = F.Lease.number(2)
private let owners = [a.id: ProfileID(), b.id: ProfileID()]

private func wire(_ metadata: EngineNetworkMetadata, _ plan: RouteSlicePlan.Plan, foreign: [RouteRequest] = [], dnsRoutes: [RouteRequest] = [],
                  dnsPlan: EngineNetworkReport.DNSPlan? = nil, leftOut: [String] = [], added: [String] = []) throws -> EngineNetworkReport {
    var report = RouteSliceApplier.Report(plan: plan, installed: plan.tunnelRoutes.filter { !foreign.contains($0) }, foreignRoutes: foreign)
    report.dnsServerRoutes = dnsRoutes
    return try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0, owners: owners,
                                                       dnsLabel: dnsPlan == nil ? nil : .dnsConfigured, dnsPlan: dnsPlan,
                                                       leftOutRoutes: leftOut.map(F.prefix), addedRoutes: added.map(F.prefix)))
}

private func appRoutes(_ metadata: EngineNetworkMetadata, _ report: EngineNetworkReport) -> Set<IPPrefix> {
    Set(RouteOverlap.routes(metadata, added: report.addedRoutes, excludes: metadata.ipv4SplitExclude + metadata.ipv6SplitExclude + report.leftOutRoutes,
                            skipped: report.skipped).compactMap(\.prefix))
}

struct RouteOverlapPlanCase: CustomTestStringConvertible, Sendable {
    let testDescription: String
    let push: CrossLeaseFixture.Push
    var lans: [String] = []
    var cap = RouteSlicePlan.maximumTunnelRoutes
}

private let cases: [RouteOverlapPlanCase] = [
    .init(testDescription: "plain", push: Push(v4: ["198.51.100.0/24", "203.0.113.0/24", "203.0.113.0/24"], v6: ["2001:db8:5::/48"])),
    .init(testDescription: "excludes in both families",
          push: Push(v4: ["198.51.100.0/24"], v4Exclude: ["0.0.0.0/32", "198.51.100.64/26", "198.51.100.7/32"],
                     v6: ["2001:db8:7::/48"], v6Exclude: ["2001:db8:7:1::/64"])),
    .init(testDescription: "ranges the user leaves out, in both families and beside an exclude",
          push: Push(v4: ["198.51.100.0/24", "203.0.113.0/24"], v4Exclude: ["198.51.100.64/26"], v6: ["2001:db8:7::/48"],
                     leftOut: ["198.51.100.0/28", "203.0.113.0/24", "2001:db8:7:1::/64"])),
    .init(testDescription: "routes the user adds: a repeated one, one with excludes inside, one excluded whole",
          push: Push(v4: ["198.51.100.0/24"], v4Exclude: ["203.0.113.64/26", "192.0.2.0/24"],
                     leftOut: ["203.0.113.0/28"], added: ["192.0.2.0/25", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:7::/48"])),
    .init(testDescription: "only routes the user adds", push: Push(added: ["203.0.113.0/24"])),
    .init(testDescription: "an include the excludes remove", push: Push(v4: ["198.51.100.0/25", "203.0.113.0/24"], v4Exclude: ["198.51.100.0/24"])),
    .init(testDescription: "includes that leave the same pieces", push: Push(v4: ["198.51.100.0/24", "198.51.100.0/25"], v4Exclude: ["198.51.100.128/25"])),
    .init(testDescription: "too wide, with excludes", push: Push(v4: ["0.0.0.0/0", "198.51.100.0/24"], v4Exclude: ["203.0.113.0/24"], v6: ["::/0"])),
    .init(testDescription: "special ranges", push: Push(v4: ["224.0.0.0/8", "169.0.0.0/8"], v6: ["ff00::/16"])),
    .init(testDescription: "a local network", push: Push(v4: ["192.0.2.0/24", "192.0.0.0/16", "198.51.100.0/24"]), lans: ["192.0.2.0/24"]),
    .init(testDescription: "a tunnel's own address", push: Push(v4: ["198.51.100.201/32", "198.51.100.0/25"])),
    .init(testDescription: "over the cap", push: Push(v4: ["198.51.100.0/24", "203.0.113.0/24"], v6: ["2001:db8:5::/48"]), cap: 2),
]

@Suite("Route overlap: the app's routes against the helper's plan")
struct RouteOverlapPlanTests {
    @Test("the app finds exactly the planned routes", arguments: cases)
    func planned(_ item: RouteOverlapPlanCase) throws {
        var network = F.Network()
        network.lans = item.lans.map(F.prefix)
        // An attached network has its own route, also the router's way.
        if !item.lans.isEmpty { network.baseRows.append(F.lanV4) }
        let plan = try network.connect(a, item.push, cap: item.cap)
        let metadata = try F.metadata(a, item.push)
        let report = try wire(metadata, plan, leftOut: item.push.leftOut, added: item.push.added)
        #expect(report.skippedOverflow == 0)
        #expect(appRoutes(metadata, report) == Set(plan.tunnelRoutes.map(\.prefix)))
        #expect(Int(report.installedRouteCount) == appRoutes(metadata, report).count)
    }

    @Test("a route another VPN or another program has is not one of them, and the used VPN follows")
    func held() throws {
        var network = F.Network()
        let pushA = Push(v4: ["198.51.100.0/24"]), pushB = Push(v4: ["198.51.100.0/24", "198.51.100.0/28", "203.0.113.0/24"])
        let planA = try network.connect(a, pushA), planB = try network.connect(b, pushB)
        let (metadataA, metadataB) = (try F.metadata(a, pushA), try F.metadata(b, pushB))
        let foreign = try #require(planB.tunnelRoutes.first { $0.prefix == F.prefix("203.0.113.0/24") })
        let (reportA, reportB) = (try wire(metadataA, planA), try wire(metadataB, planB, foreign: [foreign]))
        #expect(appRoutes(metadataB, reportB) == [F.prefix("198.51.100.0/28")])
        let (idA, idB) = (try #require(owners[a.id]), try #require(owners[b.id]))
        let overlap = try #require(RouteOverlap.find([.init(id: idA, metadata: metadataA, report: reportA),
                                                      .init(id: idB, metadata: metadataB, report: reportB)]).first)
        #expect(overlap.parts.first == .init(prefix: F.prefix("198.51.100.0/28"), used: idB))
        #expect(overlap.parts.dropFirst().allSatisfy { $0.used == idA } && overlap.parts.count == 5)
    }

    @Test("what one VPN leaves out goes to the other one, and is no shared address")
    func leftOut() throws {
        var network = F.Network()
        let pushA = Push(v4: ["198.51.100.0/24"], leftOut: ["198.51.100.0/25"]), pushB = Push(v4: ["198.51.100.0/24"])
        let planA = try network.connect(a, pushA), planB = try network.connect(b, pushB)
        let (idA, idB) = (try #require(owners[a.id]), try #require(owners[b.id]))
        let overlaps = RouteOverlap.find([
            .init(id: idA, metadata: try F.metadata(a, pushA), report: try wire(F.metadata(a, pushA), planA, leftOut: pushA.leftOut)),
            .init(id: idB, metadata: try F.metadata(b, pushB), report: try wire(F.metadata(b, pushB), planB)),
        ])
        #expect(overlaps.count == 1)
        #expect(overlaps.first?.parts == [.init(prefix: F.prefix("198.51.100.128/25"), used: idA)])
    }

    @Test("a cut list of skips leaves the app with more routes than are installed, never fewer")
    func cutList() throws {
        let push = Push(v4: (0..<40).map { "198.51.100.\($0)/32" } + ["203.0.113.0/24"])
        var network = F.Network()
        network.lans = [F.prefix("198.51.100.0/26")]
        let plan = try network.connect(a, push)
        let metadata = try F.metadata(a, push)
        let report = try wire(metadata, plan)
        #expect(report.skippedOverflow == 8)
        #expect(appRoutes(metadata, report).isSuperset(of: plan.tunnelRoutes.map(\.prefix)))
        #expect(appRoutes(metadata, report).count > Int(report.installedRouteCount))
    }

    /// The helper's DNS plan and guard plan give the host routes; `declared`
    /// are neighbours a fixture says are unused.
    @Test("with DNS configured the count fits, except with a neighbour declared unused", arguments: [
        (["198.51.100.53"], ["198.51.100.0/24"], [], 2, true),
        (["198.51.100.53", "198.51.100.61"], ["198.51.100.0/24"], [], 4, true),
        (["198.51.100.53"], ["198.51.100.0/24", "198.51.100.53/32"], [], 1, true),
        (["198.51.100.53"], ["198.51.100.0/24"], ["198.51.100.52"], 1, false),
    ])
    func dns(servers: [String], includes: [String], declared: [String], hostRoutes: Int, named: Bool) throws {
        let lease = a, push = Push(v4: includes)
        var network = F.Network()
        let plan = try network.connect(lease, push)
        let base = try F.metadata(lease, push)
        let metadata = try EngineNetworkMetadata(
            ipv4: base.ipv4, ipv6: base.ipv6, mtu: base.mtu, dnsServers: servers.map(F.address), defaultDomain: nil,
            splitDNSDomains: [DNSDomain(rawValue: "corp.test")!], ipv4SplitInclude: base.ipv4SplitInclude, ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: base.gatewayAddress, overflow: [])
        let dnsPlan = try RouteSliceDNSPlan.make(.init(
            metadata: metadata, addedDomains: [], leftOutRoutes: [], tunnelIndex: lease.tunnel, tunnelRoutes: plan.tunnelRoutes, protectedAddresses: [],
            helperTunnelHosts: [lease.hostV4, lease.hostV6], systemResolvers: [], localNetworks: [], kernelRoutes: network.baseRows,
            helperTunnelInterfaces: [lease.tunnel], remainingRouteCapacity: 10))
        #expect(dnsPlan.servers == servers.map(F.address))
        let guards = ResolverGuardPlan.make(servers: dnsPlan.servers, loopbackIndex: 1, facts: .init(
            declaredUnused: Set(declared.map(F.address)), localNetworks: [], attachedSubnets: [], localAddresses: [], gateway: metadata.gatewayAddress,
            systemResolvers: [], protectedAddresses: [], helperTunnelHosts: [lease.hostV4], otherLeaseServers: [], otherLeaseGuards: [],
            kernelRoutes: network.kernelRoutes.filter { $0.prefix.address.family == .ipv4 },
            carrier: .init(tunnelIndex: lease.tunnel, tunnelRoutes: plan.tunnelRoutes, remainingCapacity: 10)))
        guard case .ready(_, let pins) = guards else {
            Issue.record("the guards are not ready: \(guards)")
            return
        }
        let routes = dnsPlan.pinnedRoutes + pins
        #expect(routes.count == hostRoutes)
        let report = try wire(metadata, plan, dnsRoutes: routes, dnsPlan: EngineSupervisor.reportedPlan(dnsPlan))
        #expect(report.dns == .configured && Int(report.installedRouteCount) == plan.tunnelRoutes.count + hostRoutes)

        let other = F.Lease.number(2), otherPush = Push(v4: ["198.51.100.0/28"])
        let otherPlan = try network.connect(other, otherPush), otherMetadata = try F.metadata(other, otherPush)
        let (id, otherID) = (try #require(owners[lease.id]), try #require(owners[other.id]))
        let overlap = try #require(RouteOverlap.find([
            .init(id: id, metadata: metadata, report: report),
            .init(id: otherID, metadata: otherMetadata, report: try wire(otherMetadata, otherPlan)),
        ]).first)
        #expect(overlap.parts == [.init(prefix: F.prefix("198.51.100.0/28"), used: named ? otherID : nil)])
    }

    @Test("the special-purpose ranges are the helper's")
    func specialRanges() throws {
        #expect(RouteOverlap.specialPrefixes.count == 11)
        // The helper drops each range, and keeps what lies right beside it.
        for special in RouteOverlap.specialPrefixes {
            let range = AddressBlock(special).range
            for edge in [range.first, range.last] { #expect(try RoutePreprocessing.isSpecialDestination(#require(edge.literal))) }
            for beside in [range.first.previous, range.last.next].compactMap({ $0 }) {
                let inAnother = RouteOverlap.specialPrefixes.contains { AddressRange.common([AddressBlock($0).range], [.init(first: beside, last: beside)]) != [] }
                #expect(try RoutePreprocessing.isSpecialDestination(#require(beside.literal)) == inAnother)
            }
        }
    }
}
#endif
