import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Route slice S4b: applying a route-slice engine's plan before it is reported
// up. Doubles only: the physical interface is index 4, every fake tunnel 9.

#if ZEOVPN_ROUTE_SLICE
private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private let defaultRoute = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let protection = RouteRequest(prefix: prefix("203.0.113.1/32"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let gatewayNet = RouteRequest(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
private let otherNet = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)

private func routedMetadata(includes: [String] = ["203.0.113.0/24", "198.51.100.0/25"], dns: [String] = ["198.51.100.53"],
                            overflow: EngineNetworkOverflow = [], split: [String] = [], defaultDomain: String? = nil) throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
        dnsServers: dns.map(address), defaultDomain: defaultDomain.map { DNSDomain(rawValue: $0)! }, splitDNSDomains: split.map { DNSDomain(rawValue: $0)! },
        ipv4SplitInclude: includes.map(prefix), ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: fixtureGateway, overflow: overflow)
}

private func sliceStatus(_ fixture: EngineFixture, _ lease: CreatedLease) -> EngineStatusResult? {
    let answer = lease.capabilityBytes.withUnsafeBytes {
        fixture.supervisor.status(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), capability: $0, routeSliceSession: true)
    }
    guard case .success(let status) = answer else { return nil }
    return status
}

/// Starts a route-slice engine and brings its runner up with `metadata`.
private func startSlice(_ fixture: EngineFixture, metadata: EngineNetworkMetadata) async throws -> (CreatedLease, FakeRunner) {
    let lease = try fixture.lease(profileA, 1)
    guard case .success = fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                                   connection: fixture.connection, routeSlice: true) else {
        throw LeaseTestError.unexpectedBody
    }
    let runner = try #require(await fixture.launchedRunner())
    _ = await eventually { runner.sentCommands.contains("tunnelStart") }
    runner.push(.tlsConnected)
    runner.push(.up(metadata))
    _ = await eventually { [.up, .exited].contains(sliceStatus(fixture, lease)?.engineState) }
    return (lease, runner)
}

private func routedFixture() throws -> EngineFixture {
    let fixture = try EngineFixture()
    try fixture.harness.routes.add(defaultRoute)
    return fixture
}

@Suite("Route slice: applying the plan")
struct RouteSliceApplyTests {
    @Test("protection first, then tunnel routes; the engine is up with its protection journaled as applied")
    func success() async throws {
        let fixture = try routedFixture()
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
        let rows = fixture.harness.routes.rows
        #expect(rows.contains(RouteTableDouble.row(for: protection)) && rows.contains(RouteTableDouble.row(for: gatewayNet))
                && rows.contains(RouteTableDouble.row(for: otherNet)))
        let adds = fixture.harness.routes.operations.compactMap { if case .add(let r) = $0 { r } else { nil } }
        #expect(adds == [defaultRoute, protection, gatewayNet, otherNet])
        let journaled = try #require(try fixture.journalEngine(lease)?.network?.protectionRoutes)
        #expect(journaled.map(\.phase) == [.applied] && journaled.first?.request == protection)
        let network = try #require(sliceStatus(fixture, lease)?.network)
        #expect(network.installedRouteCount == 2 && network.protectionRouteCount == 1 && network.retainedProtectionCount == 1)
        #expect(network.skipped.isEmpty && network.failure == nil && network.dnsServersNotApplied == 1)
    }

    @Test("a tunnel route whose key a foreign route holds is skipped, never adopted; the rest apply")
    func foreignTunnelRoute() async throws {
        let fixture = try routedFixture()
        let foreign = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .address(address("192.0.2.254")), interfaceIndex: 4, scoped: false)
        try fixture.harness.routes.add(foreign)
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
        #expect(fixture.harness.routes.rows.contains(RouteTableDouble.row(for: foreign)))
        #expect(sliceStatus(fixture, lease)?.network?.skipped == [.init(prefix: prefix("198.51.100.0/25"), reason: .foreignRoute)])
    }

    @Test("a refused protection add ends the engine with networkApplyFailed and teardown leaves no protection")
    func protectionAddFails() async throws {
        let fixture = try routedFixture()
        fixture.harness.routes.failures[.add(protection)] = .unavailable(errno: EPERM)
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        // No apply succeeded: zero counts, but the pushed DNS facts are known.
        let failed = try #require(sliceStatus(fixture, lease)?.network)
        #expect(failed.failure == .routeWrite && failed.installedRouteCount == 0 && failed.protectionRouteCount == 0)
        #expect(failed.dnsServersNotApplied == 1)
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(!fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
        #expect(sliceStatus(fixture, lease)?.network?.retainedProtectionCount == 0)
    }

    @Test("an installed protection removed before the next checkpoint fails the apply, though the replan is unchanged")
    func installedProtectionRemoved() async throws {
        let fixture = try routedFixture()
        let routes = fixture.harness.routes
        // Reads: 1 initial plan, 2 checkpoint before the protection, 3 checkpoint before the tunnel routes.
        fixture.harness.snapshot.onRead = { read in if read == 3 { try? routes.delete(protection) } }
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(!routes.rows.contains(RouteTableDouble.row(for: gatewayNet)))
    }

    @Test("a reused foreign host route replaced by another path fails the apply, though the plan is unchanged")
    func reusedHostReplaced() async throws {
        let fixture = try routedFixture()
        let routes = fixture.harness.routes
        let foreignHost = RouteRequest(prefix: prefix("203.0.113.1/32"), gateway: .address(address("192.0.2.254")), interfaceIndex: 4, scoped: false)
        let replacement = RouteRequest(prefix: prefix("203.0.113.1/32"), gateway: .address(address("192.0.2.253")), interfaceIndex: 4, scoped: false)
        try routes.add(foreignHost)
        fixture.harness.snapshot.onRead = { read in if read == 2 { try? routes.delete(foreignHost); try? routes.add(replacement) } }
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
    }

    @Test("a changed underlying next hop fails the apply before any protection is written")
    func underlyingChanged() async throws {
        let fixture = try routedFixture()
        let routes = fixture.harness.routes
        let moved = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.9")), interfaceIndex: 4, scoped: false)
        fixture.harness.snapshot.onRead = { read in if read == 2 { try? routes.change(moved) } }
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(!routes.operations.contains(.add(protection)))
    }

    @Test("an unknown read, an exhausted deadline or a stop during apply end the attempt before it is up")
    func refusalsDeadlineAndStop() async throws {
        let unknown = try routedFixture()
        unknown.harness.snapshot.lans = nil
        let (first, _) = try await startSlice(unknown, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(unknown, first)?.exitReason == .networkApplyFailed })

        let stopped = try routedFixture()
        let started = try stopped.lease(profileA, 1)
        let supervisor = stopped.supervisor, leaseID = started.leaseID, bytes = started.capabilityBytes
        stopped.harness.snapshot.onRead = { read in
            if read == 2 {
                _ = bytes.withUnsafeBytes { supervisor.stop(profileID: profileA, leaseID: leaseID, attemptID: attempt(1), capability: $0) }
            }
        }
        guard case .success = stopped.supervisor.start(try startRequest(started, profile: profileA, attempt: attempt(1)),
                                                       connection: stopped.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await stopped.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try routedMetadata()))
        #expect(await eventually { sliceStatus(stopped, started)?.engineState == .exited })
        #expect(!stopped.harness.routes.operations.contains(.add(gatewayNet)))
    }

    @Test("an apply that outlives its deadline after a write ends the attempt, and teardown removes what was written")
    func lateCompletion() async throws {
        let fixture = try EngineFixture(networkApplyTimeout: .milliseconds(800))
        try fixture.harness.routes.add(defaultRoute)
        // The checkpoint after the protection add is reached past the deadline.
        fixture.harness.snapshot.onRead = { read in if read == 3 { Thread.sleep(forTimeInterval: 1.2) } }
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(fixture.harness.routes.operations.contains(.add(protection)) && !fixture.harness.routes.operations.contains(.add(gatewayNet)))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(!fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
    }

    @Test("metadata without includes comes up with no route writes even when the snapshot is unknown; route overflow is refused, DNS overflow is not")
    func noIncludesAndOverflow() async throws {
        let empty = try routedFixture()
        empty.harness.snapshot.lans = nil
        let (lease, _) = try await startSlice(empty, metadata: try routedMetadata(includes: []))
        #expect(sliceStatus(empty, lease)?.engineState == .up)
        #expect(empty.harness.routes.operations.filter { if case .add = $0 { true } else { false } }.count == 1)
        let overflow = try routedFixture()
        let metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [prefix("203.0.113.0/24")], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: .routePrefixes)
        let (second, _) = try await startSlice(overflow, metadata: metadata)
        #expect(await eventually { sliceStatus(overflow, second)?.exitReason == .networkApplyFailed })
        #expect(sliceStatus(overflow, second)?.network?.failure == .metadataOverflow)
        // Extra search suffixes and DNS servers leave the routes complete.
        let search = try routedFixture()
        let searchMetadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [prefix("203.0.113.0/24")], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: [.searchDomains, .dnsServers])
        let (third, _) = try await startSlice(search, metadata: searchMetadata)
        #expect(await eventually { sliceStatus(search, third)?.network?.installedRouteCount == 1 })
        #expect(sliceStatus(search, third)?.engineState == .up)
        #expect(sliceStatus(search, third)?.network?.failure == nil)
    }

    @Test("a stop arriving during a blocked protection add ends the attempt; nothing else is written and the protection is removed")
    func stopDuringProtectionAdd() async throws {
        let fixture = try routedFixture()
        let lease = try fixture.lease(profileA, 1)
        let supervisor = fixture.supervisor, leaseID = lease.leaseID, bytes = lease.capabilityBytes
        fixture.harness.routes.onAdd = { request in
            guard request == protection else { return }
            _ = bytes.withUnsafeBytes { supervisor.stop(profileID: profileA, leaseID: leaseID, attemptID: attempt(1), capability: $0) }
        }
        guard case .success = supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                               connection: fixture.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try routedMetadata()))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(!fixture.harness.routes.operations.contains(.add(gatewayNet)))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(!fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
    }

    @Test("a tunnel add that returns past the deadline fails the attempt and its installed routes are rolled back")
    func deadlineDuringTunnelAdd() async throws {
        let fixture = try EngineFixture(networkApplyTimeout: .milliseconds(800))
        try fixture.harness.routes.add(defaultRoute)
        fixture.harness.routes.onAdd = { request in if request == gatewayNet { Thread.sleep(forTimeInterval: 1.2) } }
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        let rows = fixture.harness.routes.rows
        #expect(!rows.contains(RouteTableDouble.row(for: gatewayNet)) && !rows.contains(RouteTableDouble.row(for: otherNet)))
        #expect(await eventually { !fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)) })
    }

    @Test("a failed second tunnel add rolls back the first, leaves foreign routes untouched and removes the protection")
    func secondTunnelAddFails() async throws {
        let fixture = try routedFixture()
        let foreign = RouteRequest(prefix: prefix("198.51.100.128/25"), gateway: .address(address("192.0.2.254")), interfaceIndex: 4, scoped: false)
        try fixture.harness.routes.add(foreign)
        fixture.harness.routes.failures[.add(otherNet)] = .unavailable(errno: EPERM)
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(await eventually { fixture.harness.routes.rows == [RouteTableDouble.row(for: defaultRoute), RouteTableDouble.row(for: foreign)] })
    }

    @Test("a tunnel route removed before the final checkpoint fails the attempt though the replan is unchanged")
    func installedTunnelRouteRemoved() async throws {
        let fixture = try routedFixture()
        let routes = fixture.harness.routes
        // Reads: 1 plan, 2 before the protection, 3 before the tunnel routes, 4 final.
        fixture.harness.snapshot.onRead = { read in if read == 4 { try? routes.delete(otherNet) } }
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
    }

    @Test("an uncertain protection cleanup keeps the record and so the slot")
    func uncertainCleanupKeepsSlot() async throws {
        let fixture = try routedFixture()
        fixture.harness.routes.failures[.delete(protection)] = .unavailable(errno: EPERM)
        let (lease, _) = try await startSlice(fixture, metadata: try routedMetadata())
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(try fixture.journalEngine(lease)?.network?.protectionRoutes.count == 1)
        // Cleanup pending answers first (quiescing); the slot stays held behind it.
        let other = try fixture.lease(profileB, 2)
        let sliceStart = failureCode(fixture.supervisor.start(try startRequest(other, profile: profileB, attempt: attempt(2)),
                                                              connection: fixture.connection, routeSlice: true))
        #expect(sliceStart == .quiescing || sliceStart == .routeSliceBusy)
        #expect(failureCode(try fixture.start(other, profileB, attempt(3))) != nil)
    }

    @Test("a tunnel network route carrying the kernel-added PRCLONING flag still matches; host protections stay strict")
    func measuredTunnelFlags() throws {
        let row = RouteTableDouble.row(for: gatewayNet)
        #expect(row.flags & UInt32(RTF_PRCLONING) != 0)
        #expect(ProtectionRouteMatcher.observeTunnelRoute(gatewayNet, in: [row]) == .matching)
        #expect(ProtectionRouteMatcher.observe(gatewayNet, in: [row]) == .foreign)
        // Other kernel flags are still refused on a tunnel route.
        let cloned = KernelRoute(prefix: row.prefix, gateway: row.gateway, interfaceIndex: row.interfaceIndex, flags: row.flags | UInt32(RTF_WASCLONED))
        #expect(ProtectionRouteMatcher.observeTunnelRoute(gatewayNet, in: [cloned]) == .foreign)
        // A host protection with PRCLONING is never matched, by either path.
        let protectionRow = RouteTableDouble.row(for: protection)
        let marked = KernelRoute(prefix: protectionRow.prefix, gateway: protectionRow.gateway, interfaceIndex: protectionRow.interfaceIndex,
                                 flags: protectionRow.flags | UInt32(RTF_PRCLONING))
        #expect(ProtectionRouteMatcher.observe(protection, in: [marked]) == .foreign)
        #expect(ProtectionRouteMatcher.observeTunnelRoute(protection, in: [marked]) == .foreign)
    }

    @Test("publication refuses an expired deadline and a stop requested before it")
    func publicationGuards() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        func engine() throws -> SupervisedEngine {
            SupervisedEngine(leaseID: lease.leaseID, profileID: profileA, attemptID: attempt(1), connection: EngineConnectionToken(),
                             gatewayAddress: fixtureGateway, handoff: EngineStartHandoff(try startRequest(lease, profile: profileA, attempt: attempt(1))),
                             routeSlice: true)
        }
        let report = RouteSliceApplier.Report(
            plan: .init(outcome: .noSplitRoutes, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                        dnsServersNotApplied: 0, dnsDomainsNotApplied: 0), installed: [], foreignRoutes: [])
        let now = ContinuousClock.now
        let expired = try engine()
        #expect(!expired.markRoutedUp(metadata: try routedMetadata(), report: report, deadline: now, now: { now }))
        let stopped = try engine()
        _ = stopped.requestStop(nil)
        #expect(!stopped.markRoutedUp(metadata: try routedMetadata(), report: report, deadline: now.advanced(by: .seconds(5)), now: { now }))
        let fresh = try engine()
        #expect(fresh.markRoutedUp(metadata: try routedMetadata(), report: report, deadline: now.advanced(by: .seconds(5)), now: { now }))
        #expect(fresh.networkReport == report)
        // A refused publication still keeps the historical report and the first failure.
        expired.recordNetworkFailure(.deadline, report: report)
        expired.recordNetworkFailure(.changed)
        #expect(expired.networkFacts.report == report && expired.networkFacts.failure == .deadline)
    }

    @Test("a failure after a successful apply keeps the apply counts beside the failure")
    func historicalCounts() throws {
        let plan = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [gatewayNet, otherNet], protections: [], reusedHostRoutes: [],
                                       skipped: [], dnsServersNotApplied: 0, dnsDomainsNotApplied: 0)
        let report = RouteSliceApplier.Report(plan: plan, installed: [gatewayNet], foreignRoutes: [otherNet])
        let wire = try #require(EngineSupervisor.networkReport(report, failure: .deadline, metadata: try routedMetadata(dns: ["198.51.100.53", "198.51.100.54"]),
                                                               retained: 0))
        #expect(wire.installedRouteCount == 1 && wire.failure == .deadline && wire.dnsServersNotApplied == 2)
        #expect(wire.skipped == [.init(prefix: otherNet.prefix, reason: .foreignRoute)])
        // Nothing to report before metadata, or while applying is unfinished.
        #expect(EngineSupervisor.networkReport(report, failure: nil, metadata: nil, retained: 0) == nil)
        #expect(EngineSupervisor.networkReport(nil, failure: nil, metadata: try routedMetadata(), retained: 0) == nil)
    }

    @Test("DNS publication is held exactly after a successful connect apply with a pushed server and an accepted domain")
    func publicationHeld() throws {
        let plan = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [gatewayNet], protections: [], reusedHostRoutes: [],
                                       skipped: [], dnsServersNotApplied: 0, dnsDomainsNotApplied: 0)
        let report = RouteSliceApplier.Report(plan: plan, installed: [gatewayNet], foreignRoutes: [])
        let pushed = try routedMetadata(split: ["corp.test"])
        let held = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: pushed, retained: 0))
        #expect(held.dns == .publicationHeld && held.dnsServersNotApplied == 1 && held.dnsDomainsNotApplied == 1)
        // A default domain alone counts; a later failed takeover keeps it.
        #expect(EngineSupervisor.networkReport(report, failure: nil, metadata: try routedMetadata(defaultDomain: "corp.test"), retained: 0)?.dns
            == .publicationHeld)
        let takeover = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: pushed, retained: 0, takeoverFailed: true))
        #expect(takeover.dns == .publicationHeld && takeover.failure == .takeoverFailed)
        // A failed apply, with or without counts, is never held.
        #expect(EngineSupervisor.networkReport(report, failure: .deadline, metadata: pushed, retained: 0)?.dns == nil)
        #expect(EngineSupervisor.networkReport(nil, failure: .deadline, metadata: pushed, retained: 0)?.dns == nil)
        // Pending: no report at all.
        #expect(EngineSupervisor.networkReport(nil, failure: nil, metadata: pushed, retained: 0) == nil)
        // Missing DNS metadata: no server, no domain, or only refused domains.
        let special = try routedMetadata(split: ["local"])
        #expect(RouteSliceDNSPlan.domains(special).0.isEmpty)
        for metadata in [try routedMetadata(dns: [], split: ["corp.test"]), try routedMetadata(), special] {
            let report = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0))
            #expect(report.dns == nil)
        }
    }

    @Test("a reconnect that changes route policy ends the engine; a DNS-only change keeps it up")
    func reconnect() async throws {
        let fixture = try routedFixture()
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        runner.push(.reconnecting)
        runner.push(.metadata(try routedMetadata(dns: ["198.51.100.54", "198.51.100.55"])))
        // A DNS-only reconnect refreshes the DNS facts and keeps the apply counts.
        // The facts are recorded before the engine is marked up again, so wait
        // for both rather than reading the status in between.
        #expect(await eventually {
            let status = sliceStatus(fixture, lease)
            return status?.network?.dnsServersNotApplied == 2 && status?.engineState == .up
        })
        let kept = try #require(sliceStatus(fixture, lease))
        #expect(kept.engineState == .up && kept.network?.installedRouteCount == 2 && kept.network?.failure == nil)
        runner.push(.reconnecting)
        runner.push(.metadata(try routedMetadata(includes: ["203.0.113.0/24"], dns: [])))
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        // The policy change is the failure; the historical counts and the latest DNS facts remain.
        let ended = try #require(sliceStatus(fixture, lease)?.network)
        #expect(ended.failure == .changed && ended.installedRouteCount == 2 && ended.protectionRouteCount == 1)
        #expect(ended.dnsServersNotApplied == 0)
    }

    @Test("a reconnect changing only overflow: DNS or search kinds keep the engine up; route truncation ends it with identical prefix lists")
    func reconnectOverflowOnly() async throws {
        let fixture = try routedFixture()
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        for kinds: EngineNetworkOverflow in [.searchDomains, .dnsServers, [.dnsServers, .searchDomains, .splitDNSDomains], []] {
            runner.push(.reconnecting)
            runner.push(.metadata(try routedMetadata(overflow: kinds)))
            #expect(await eventually {
                let status = sliceStatus(fixture, lease)
                return status?.metadata?.overflow == kinds && status?.engineState == .up
            })
            let kept = try #require(sliceStatus(fixture, lease))
            #expect(kept.network?.failure == nil && kept.network?.installedRouteCount == 2 && kept.exitReason == nil)
        }
        // The same prefix lists, now reported truncated: the installed plan no
        // longer matches complete routes.
        runner.push(.reconnecting)
        runner.push(.metadata(try routedMetadata(overflow: [.routePrefixes, .searchDomains])))
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(sliceStatus(fixture, lease)?.network?.failure == .changed)
    }
}
#endif
