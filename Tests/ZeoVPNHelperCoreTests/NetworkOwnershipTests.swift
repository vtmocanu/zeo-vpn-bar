import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M2 step 3a: the serial network section, the single-lease path through it,
// the release executor (exercised with extra table entries; no second engine
// is admitted) and two-phase startup recovery. Doubles only; documentation
// addresses; the physical interface is index 4.

private typealias F = CrossLeaseFixture
private typealias Route = LeaseJournalSnapshot.ProtectionRoute

private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }

/// Holds the section on its own thread until `gate` is released.
private func holdSection(_ network: NetworkOwnership, until gate: Gate) async {
    Thread { _ = network.withSection { _ in gate.wait() } }.start()
    _ = await eventually { gate.hasWaiter }
}

@Suite("Network section: the serial lock")
struct NetworkSectionTests {
    @Test("waiting for the section counts against the deadline: nothing runs once it has passed")
    func waitingCountsAgainstDeadline() async throws {
        let network = NetworkOwnership()
        let gate = Gate()
        await holdSection(network, until: gate)
        // The holder leaves well after the deadline: the waiter must give up
        // at the deadline, not when the section frees.
        Thread {
            Thread.sleep(forTimeInterval: 1.5)
            gate.release()
        }.start()
        let began = ContinuousClock.now
        var ran = false
        let result = network.withSection(until: began.advanced(by: .milliseconds(150))) { _ in ran = true }
        let waited = began.duration(to: .now)
        #expect(result == nil && !ran)
        #expect(waited >= .milliseconds(150) && waited < .seconds(1))
        #expect(network.withSection(until: ContinuousClock.now.advanced(by: .seconds(5))) { _ in true } == true)
    }

    @Test("an injected clock passing the deadline ends the wait")
    func injectedClockEndsWait() async throws {
        let network = NetworkOwnership()
        let gate = Gate()
        let clock = TestClock()
        await holdSection(network, until: gate)
        let deadline = clock.now.advanced(by: .seconds(5))
        Thread {
            Thread.sleep(forTimeInterval: 0.1)
            clock.advance(by: .seconds(6))
        }.start()
        let began = ContinuousClock.now
        #expect(network.withSection(until: deadline, now: { clock.now }) { _ in true } == nil)
        #expect(began.duration(to: .now) < .seconds(3))
        gate.release()
    }

    @Test("a waiter whose holder leaves in time runs, and the table it changes is kept")
    func waiterRunsAndCommits() async throws {
        let network = NetworkOwnership()
        let gate = Gate()
        await holdSection(network, until: gate)
        let lease = F.Lease.number(1)
        Thread {
            Thread.sleep(forTimeInterval: 0.1)
            gate.release()
        }.start()
        let ran = network.withSection(until: ContinuousClock.now.advanced(by: .seconds(5))) { table in
            table.register(leaseID: lease.id, attemptID: attempt(1), tunnelIndex: lease.tunnel, metadata: try! F.metadata(lease, .init()))
            return true
        }
        #expect(ran == true)
        #expect(network.snapshot.leases.map(\.leaseID) == [lease.id])
    }
}

@Suite("Protection cleanup: a key subset")
struct ProtectionCleanupSubsetTests {
    private func record(_ destination: String) -> Route {
        Route(destination: destination, gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
              interfaceIndex: 4, scoped: false, phase: .applied)
    }

    @Test("only the named keys are removed; the others stay in place in every committed list")
    func removesOnlySubset() throws {
        let routes = RouteTableDouble()
        let all = [record("203.0.113.9/32"), record("203.0.113.10/32"), record("203.0.113.11/32")]
        for route in all { try routes.add(try #require(route.request)) }
        var commits: [[Route]] = []
        let keys: Set<String> = [all[0].key, all[2].key]
        let outcome = ProtectionCleanup.run(all, keys: keys, table: routes) { commits.append($0); return true }
        #expect(outcome.isClean)
        var removing = all[0]
        removing.phase = .removing
        // Each commit is the whole list, the untouched record in its place.
        #expect(commits.first == [removing, all[1], all[2]])
        #expect(commits.last == [all[1]])
        #expect(commits.allSatisfy { $0.contains(all[1]) })
        #expect(routes.rows == [RouteTableDouble.row(for: try #require(all[1].request))])
    }
}

#if ZEOVPN_ROUTE_SLICE
private let defaultRoute = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let protection = RouteRequest(prefix: prefix("203.0.113.1/32"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let gatewayNet = RouteRequest(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
private let otherNet = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)

private func routedMetadata() throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
        dnsServers: [address("198.51.100.53")], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: [prefix("203.0.113.0/24"), prefix("198.51.100.0/25")], ipv4SplitExclude: [], ipv6SplitInclude: [],
        ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: false)
}

private func sliceStatus(_ fixture: EngineFixture, _ lease: CreatedLease) -> EngineStatusResult? {
    let answer = lease.capabilityBytes.withUnsafeBytes {
        fixture.supervisor.status(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), capability: $0, routeSliceSession: true)
    }
    guard case .success(let status) = answer else { return nil }
    return status
}

/// Starts a route-slice engine and pushes `up`; does not wait for the apply.
/// `beforeUp` runs once the runner is launched (admission is over).
private func startSlice(_ fixture: EngineFixture, _ lease: CreatedLease, beforeUp: () async -> Void = {}) async throws -> FakeRunner {
    guard case .success = fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                                   connection: fixture.connection, routeSlice: true) else {
        throw LeaseTestError.unexpectedBody
    }
    let runner = try #require(await fixture.launchedRunner())
    _ = await eventually { runner.sentCommands.contains("tunnelStart") }
    await beforeUp()
    runner.push(.tlsConnected)
    runner.push(.up(try routedMetadata()))
    return runner
}

private func routedFixture(networkApplyTimeout: Duration = .seconds(10)) throws -> EngineFixture {
    let fixture = try EngineFixture(networkApplyTimeout: networkApplyTimeout)
    try fixture.harness.routes.add(defaultRoute)
    return fixture
}

private func adds(_ routes: RouteTableDouble) -> [RouteRequest] {
    routes.operations.compactMap { if case .add(let request) = $0 { request } else { nil } }
}

private func deletes(_ routes: RouteTableDouble, from start: Int = 0) -> [RouteRequest] {
    routes.operations.dropFirst(start).compactMap { if case .delete(let request) = $0 { request } else { nil } }
}

@Suite("Network section: the single-lease route path")
struct NetworkSectionSingleLeaseTests {
    @Test("an apply still waiting for the section at its deadline fails with deadline and writes nothing; teardown waits for the section")
    func deadlineWhileWaiting() async throws {
        let fixture = try routedFixture(networkApplyTimeout: .milliseconds(600))
        let gate = Gate()
        let lease = try fixture.lease(profileA, 1)
        _ = try await startSlice(fixture, lease) { await holdSection(fixture.supervisor.network, until: gate) }
        #expect(await eventually { sliceStatus(fixture, lease)?.network?.failure == .deadline })
        #expect(adds(fixture.harness.routes) == [defaultRoute])
        #expect(sliceStatus(fixture, lease)?.engineState != .exited)
        gate.release()
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(adds(fixture.harness.routes) == [defaultRoute])
    }

    @Test("an attempt whose engine record changed while it waited is revalidated and refused before any write")
    func staleAttemptRefused() async throws {
        let fixture = try routedFixture()
        let network = fixture.supervisor.network
        let gate = Gate()
        let lease = try fixture.lease(profileA, 1)
        _ = try await startSlice(fixture, lease) { await holdSection(network, until: gate) }
        #expect(await eventually { network.waitingCount == 1 })
        // The record is gone (for example, a cleanup retry cleared it): this
        // attempt no longer owns anything it could write under.
        #expect(fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attempt(1), quarantining: nil))
        gate.release()
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(sliceStatus(fixture, lease)?.network?.failure == .stopped)
        #expect(adds(fixture.harness.routes) == [defaultRoute])
        #expect(network.snapshot == NetworkOwnership.Table())
    }

    @Test("one lease's routes, journal and report are what the single-lease plan gives; the table owns them until teardown")
    func singleLeaseUnchanged() async throws {
        let fixture = try routedFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await startSlice(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .up })
        let routes = fixture.harness.routes
        // The plan without any cross-lease context, from the same facts.
        let legacy = try RouteSlicePlan.make(.init(
            leaseID: lease.leaseID, metadata: try routedMetadata(), tunnelIndex: 9, helperTunnelInterfaces: [9],
            helperTunnelHosts: [address("198.51.100.200")], localNetworks: [], systemResolvers: [],
            kernelRoutes: [RouteTableDouble.row(for: defaultRoute)], journaledProtections: []))
        #expect(adds(routes) == [defaultRoute] + legacy.protections.compactMap(\.request) + legacy.tunnelRoutes)
        #expect(legacy.tunnelRoutes == [gatewayNet, otherNet] && legacy.protections.compactMap(\.request) == [protection])
        let journaled = try #require(try fixture.journalEngine(lease)?.network?.protectionRoutes)
        #expect(journaled == legacy.protections.map { var r = $0; r.phase = .applied; return r })
        let expected = try EngineNetworkReport(
            installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1, skipped: [],
            skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 0, failure: nil)
        #expect(sliceStatus(fixture, lease)?.network == expected)
        let table = fixture.supervisor.network.snapshot
        #expect(table.leases.map(\.leaseID) == [lease.leaseID] && table.leases.first?.order == 0)
        #expect(table.view.tunnelRoutes == legacy.tunnelRoutes.map { .init(owner: lease.leaseID, route: $0) })
        #expect(table.view.protections == journaled.map { .init(holder: lease.leaseID, record: $0, references: [lease.leaseID]) })

        let before = routes.operations.count
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(deletes(routes, from: before) == [protection])
        let after = fixture.supervisor.network.snapshot
        #expect(after.leases.isEmpty && after.view == .empty)
        #expect(fixture.coordinator.currentHealth().mode == .active)
    }

    @Test("an add refused with EEXIST after the plan stays a foreign skip; the re-plan's foreign key is that difference only")
    func racedForeignKey() async throws {
        let fixture = try routedFixture()
        let routes = fixture.harness.routes
        let foreign = RouteRequest(prefix: otherNet.prefix, gateway: .address(address("192.0.2.254")), interfaceIndex: 4, scoped: false)
        routes.onAdd = { request in if request == otherNet { try? routes.add(foreign) } }
        let lease = try fixture.lease(profileA, 1)
        _ = try await startSlice(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .up })
        let network = try #require(sliceStatus(fixture, lease)?.network)
        #expect(network.installedRouteCount == 1 && network.skipped == [.init(prefix: otherNet.prefix, reason: .foreignRoute)])
        #expect(routes.rows.contains(RouteTableDouble.row(for: foreign)))
        #expect(fixture.supervisor.network.snapshot.view.tunnelRoutes == [.init(owner: lease.leaseID, route: gatewayNet)])
    }

    @Test("a foreign row appearing at a planned key before its add is skipped as foreign; the attempt continues and nothing is added there")
    func foreignBeforeAdd() async throws {
        let fixture = try routedFixture()
        let routes = fixture.harness.routes
        let foreign = RouteRequest(prefix: otherNet.prefix, gateway: .address(address("192.0.2.254")), interfaceIndex: 4, scoped: false)
        // Reads: 1 plan, 2 before the protection, 3 before the tunnel routes, 4 final.
        fixture.harness.snapshot.onRead = { read in if read == 2 { try? routes.add(foreign) } }
        let lease = try fixture.lease(profileA, 1)
        _ = try await startSlice(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .up })
        let network = try #require(sliceStatus(fixture, lease)?.network)
        #expect(network.installedRouteCount == 1 && network.protectionRouteCount == 1 && network.failure == nil)
        #expect(network.skipped == [.init(prefix: otherNet.prefix, reason: .foreignRoute)])
        #expect(adds(routes) == [defaultRoute, foreign, protection, gatewayNet])
        #expect(routes.rows.contains(RouteTableDouble.row(for: foreign)))
        #expect(fixture.supervisor.network.snapshot.view.tunnelRoutes == [.init(owner: lease.leaseID, route: gatewayNet)])
    }
}

// MARK: Gateway protection at admission

/// A connected lease in the table only (no engine, no journal record) whose
/// tunnel route on tunnel 20 covers the fixture gateway 203.0.113.1.
private let coverLease = syntheticLeaseID(77)
private let cover = RouteRequest(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 20), interfaceIndex: 20, scoped: false)

private func coveredFixture(underlying: Bool = true, networkApplyTimeout: Duration = .seconds(10)) throws -> EngineFixture {
    let fixture = try EngineFixture(networkApplyTimeout: networkApplyTimeout)
    if underlying { try fixture.harness.routes.add(defaultRoute) }
    try fixture.harness.routes.add(cover)
    let metadata = try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.220"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
        dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [cover.prefix], ipv4SplitExclude: [],
        ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: address("198.51.100.177"), overflow: false)
    _ = fixture.supervisor.network.withSection { table in
        table.register(leaseID: coverLease, attemptID: attempt(77), tunnelIndex: 20, metadata: metadata)
        table.view.tunnelRoutes.append(.init(owner: coverLease, route: cover))
    }
    return fixture
}

/// The covering lease's table entry and row, as a test set them up.
private func expectCoverUntouched(_ fixture: EngineFixture, sourceLocation: SourceLocation = #_sourceLocation) {
    let table = fixture.supervisor.network.snapshot
    #expect(table.leases.map(\.leaseID) == [coverLease], sourceLocation: sourceLocation)
    #expect(table.view.tunnelRoutes == [.init(owner: coverLease, route: cover)], sourceLocation: sourceLocation)
    #expect(fixture.harness.routes.rows.contains(RouteTableDouble.row(for: cover)), sourceLocation: sourceLocation)
    #expect(!fixture.harness.routes.operations.contains(.delete(cover)), sourceLocation: sourceLocation)
}

private func startOnly(_ fixture: EngineFixture, _ lease: CreatedLease) throws {
    guard case .success = fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                                   connection: fixture.connection, routeSlice: true) else {
        throw LeaseTestError.unexpectedBody
    }
}

private func gatewayRecord() -> Route {
    Route(destination: "203.0.113.1/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: 4, scoped: false, phase: .applied)
}

/// Lets a stop's interface check find the tunnel gone, removing its routes
/// with it as the kernel would.
private func purgeTunnelOnClose(_ fixture: EngineFixture, _ routes: [RouteRequest]) {
    let table = fixture.harness.routes
    fixture.harness.presence.answer { _ in
        for route in routes { try? table.delete(route) }
        return .absent
    }
}

@Suite("Network section: gateway protection at admission")
struct AdmissionGatewayTests {
    @Test("a gateway another lease's route covers is protected under the new lease before its runner launches")
    func coveredGatewayProtectedBeforeLaunch() async throws {
        let fixture = try coveredFixture()
        let processes = fixture.harness.processes
        let launchesAtAdd = Flag()
        fixture.harness.routes.onAdd = { request in if request == protection { launchesAtAdd.set(processes.launches.isEmpty) } }
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        _ = try #require(await fixture.launchedRunner())
        #expect(launchesAtAdd.take())
        #expect(try fixture.journalEngine(lease)?.network?.protectionRoutes == [gatewayRecord()])
        let table = fixture.supervisor.network.snapshot
        #expect(table.connecting.map(\.leaseID) == [lease.leaseID])
        #expect(table.view.protections == [.init(holder: lease.leaseID, record: gatewayRecord(), references: [lease.leaseID])])

        // Stopped before up: the normal release deletes it; the other lease is untouched.
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(fixture.harness.routes.operations.contains(.delete(protection)))
        #expect(!fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
        expectCoverUntouched(fixture)
        #expect(fixture.supervisor.network.snapshot.view.protections.isEmpty)
    }

    @Test("an unprotectable covered gateway refuses the start: nothing launched, nothing written, the earlier lease untouched")
    func unprotectableRefused() async throws {
        let fixture = try coveredFixture(underlying: false)
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .gatewayRouteUnusable })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(adds(fixture.harness.routes) == [cover])
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        expectCoverUntouched(fixture)
        #expect(fixture.supervisor.network.snapshot.connecting.isEmpty)
    }

    @Test("an uncovered gateway is admitted as before: launched, no route written, nothing journaled")
    func uncoveredUnchanged() async throws {
        let fixture = try routedFixture()
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        _ = try #require(await fixture.launchedRunner())
        #expect(adds(fixture.harness.routes) == [defaultRoute])
        #expect(try fixture.journalEngine(lease)?.network == nil)
        #expect(fixture.supervisor.network.snapshot.view == .empty)
    }

    @Test("the connect plan shares the admission protection (one add), and the connected lease's release removes it")
    func admissionProtectionReusedAndReleased() async throws {
        let fixture = try coveredFixture()
        let routes = fixture.harness.routes
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [otherNet.prefix], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: false)))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .up })
        #expect(adds(routes) == [defaultRoute, cover, protection, otherNet])
        let network = try #require(sliceStatus(fixture, lease)?.network)
        #expect(network.installedRouteCount == 1 && network.protectionRouteCount == 0 && network.retainedProtectionCount == 1)
        let table = fixture.supervisor.network.snapshot
        #expect(table.connecting.isEmpty && table.leases.map(\.leaseID) == [coverLease, lease.leaseID])
        #expect(table.view.protections == [.init(holder: lease.leaseID, record: gatewayRecord(), references: [lease.leaseID])])

        purgeTunnelOnClose(fixture, [otherNet])
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(deletes(routes).contains(protection) && !routes.rows.contains(RouteTableDouble.row(for: protection)))
        expectCoverUntouched(fixture)
        #expect(fixture.coordinator.currentHealth().mode == .active)
    }

    @Test("a shared admission protection removed during the connect apply fails it, though the re-plan is unchanged")
    func sharedProtectionRemovedFailsApply() async throws {
        let fixture = try coveredFixture()
        let routes = fixture.harness.routes
        // Reads: 1 the plan, 2 the checkpoint before the tunnel routes.
        fixture.harness.snapshot.onRead = { read in if read == 2 { try? routes.delete(protection) } }
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [otherNet.prefix], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: false)))
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(sliceStatus(fixture, lease)?.network?.failure == .changed)
        #expect(!routes.operations.contains(.add(otherNet)))
    }

    @Test("a gateway protection whose install fails refuses the start before launch; teardown prunes its intent record")
    func failedInstallRefuses() async throws {
        let fixture = try coveredFixture()
        fixture.harness.routes.failures[.add(protection)] = .unavailable(errno: EPERM)
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .gatewayRouteUnusable })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        expectCoverUntouched(fixture)
    }

    @Test("an unreadable index for the new tunnel refuses the start before launch, covered or not")
    func ownIndexUnreadableRefuses() async throws {
        let fixture = try routedFixture()
        fixture.harness.presence.unreadableIndex(["utun256"])
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .gatewayRouteUnusable })
        #expect(fixture.harness.processes.launches.isEmpty && adds(fixture.harness.routes) == [defaultRoute])
    }

    @Test("a stop arriving after the reads and before the protection write: nothing written, nothing launched")
    func stopBeforeWrite() async throws {
        let fixture = try coveredFixture()
        let routes = fixture.harness.routes
        let lease = try fixture.lease(profileA, 1)
        let supervisor = fixture.supervisor, leaseID = lease.leaseID, bytes = lease.capabilityBytes
        let armed = Flag()
        armed.set(true)
        // The admission's first dump: the stop lands while the reads run.
        routes.onRoutes = {
            guard armed.take() else { return }
            _ = bytes.withUnsafeBytes { supervisor.stop(profileID: profileA, leaseID: leaseID, attemptID: attempt(1), capability: $0) }
        }
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(adds(routes) == [defaultRoute, cover])
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        expectCoverUntouched(fixture)
    }

    @Test("a stop arriving during the protection write cancels the launch; the record stays journaled and the normal release removes it")
    func stopAfterWrite() async throws {
        let fixture = try coveredFixture()
        let routes = fixture.harness.routes
        let lease = try fixture.lease(profileA, 1)
        let supervisor = fixture.supervisor, leaseID = lease.leaseID, bytes = lease.capabilityBytes
        routes.onAdd = { request in
            guard request == protection else { return }
            _ = bytes.withUnsafeBytes { supervisor.stop(profileID: profileA, leaseID: leaseID, attemptID: attempt(1), capability: $0) }
        }
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(routes.operations.contains(.add(protection)) && routes.operations.contains(.delete(protection)))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(!routes.rows.contains(RouteTableDouble.row(for: protection)))
        expectCoverUntouched(fixture)
    }

    @Test("a deadline passing during the protection write cancels the launch; the record is released by the normal path")
    func deadlineAfterWrite() async throws {
        let fixture = try coveredFixture(networkApplyTimeout: .milliseconds(300))
        let routes = fixture.harness.routes
        routes.onAdd = { request in if request == protection { Thread.sleep(forTimeInterval: 0.5) } }
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .launchFailed })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(routes.operations.contains(.delete(protection)) && !routes.rows.contains(RouteTableDouble.row(for: protection)))
        expectCoverUntouched(fixture)
    }

    @Test("a start that fails after its gateway was protected releases the protection through the normal release")
    func failedStartReleases() async throws {
        let fixture = try coveredFixture()
        fixture.harness.processes.launchFailure = true
        let lease = try fixture.lease(profileA, 1)
        try startOnly(fixture, lease)
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .launchFailed })
        #expect(adds(fixture.harness.routes).contains(protection))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(!fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
        expectCoverUntouched(fixture)
        #expect(fixture.supervisor.network.snapshot.connecting.isEmpty)
    }
}

@Suite("Route slice: the admission gateway check")
struct RouteSliceAdmissionTests {
    private let me = syntheticLeaseID(1), holder = syntheticLeaseID(2)
    private let coverRow = RouteTableDouble.row(for: cover)
    private let underlyingRow = RouteTableDouble.row(for: defaultRoute)

    private func input(rows: [KernelRoute], journaled: [Route], installed: [Route]) -> RouteSliceAdmission.Input {
        .init(leaseID: me, gateway: fixtureGateway, helperTunnelInterfaces: [9, 20], kernelRoutes: rows, journaledProtections: journaled,
              ownership: .init(tunnelRoutes: [], protections: installed.map { .init(holder: holder, record: $0, references: [holder]) }))
    }

    @Test("an installed protection is shared only while it is journaled as applied and exactly one matching row stands at its key")
    func sharePreconditions() throws {
        let record = gatewayRecord(), row = RouteTableDouble.row(for: protection)
        let shared = try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow, row], journaled: [record], installed: [record]))
        #expect(shared == .share(.init(holder: holder, record: record, references: [holder])))
        // Its row is gone.
        #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow], journaled: [record], installed: [record])) == .unprotectable)
        // Its row changed: another next hop, or another interface.
        let otherHop = RouteTableDouble.row(for: RouteRequest(prefix: protection.prefix, gateway: .address(address("192.0.2.9")), interfaceIndex: 4, scoped: false))
        let otherInterface = RouteTableDouble.row(for: RouteRequest(prefix: protection.prefix, gateway: .address(address("192.0.2.1")), interfaceIndex: 5, scoped: false))
        for changed in [otherHop, otherInterface] {
            #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow, changed], journaled: [record], installed: [record])) == .unprotectable)
        }
        // Not journaled any more.
        #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow, row], journaled: [], installed: [record])) == .unprotectable)
    }

    @Test("a journaled record no live lease holds blocks the key: neither reused as a foreign host nor written over")
    func untrackedRecordAtKey() throws {
        let record = gatewayRecord(), matching = RouteTableDouble.row(for: protection)
        let mismatched = RouteTableDouble.row(for: RouteRequest(prefix: protection.prefix, gateway: .address(address("192.0.2.9")), interfaceIndex: 4, scoped: false))
        // Mismatched host row: without the record it would be a foreign host to reuse.
        #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow, mismatched], journaled: [], installed: [])) == .reusesForeignHost)
        #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow, mismatched], journaled: [record], installed: [])) == .unprotectable)
        // Matching row, record journaled, no live holder.
        #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow, matching], journaled: [record], installed: [])) == .unprotectable)
        // No record, no row at the key: installed as usual.
        #expect(try RouteSliceAdmission.decide(input(rows: [underlyingRow, coverRow], journaled: [], installed: [])) == .install(
            Route(destination: "203.0.113.1/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
                  interfaceIndex: 4, scoped: false, phase: .intent)))
    }

    @Test("helper tunnels: an absent interface is skipped; a present or unknown one with an unreadable index, or an unreadable own index, refuses")
    func helperTunnelIndices() {
        let presence = FakeInterfacePresence()
        presence.answer { name in name == "utun258" ? .absent : name == "utun259" ? .unknown(errno: EIO) : .present }
        presence.unreadableIndex(["utun258"])
        // Own unit 256 (index 9), another journaled 257 present and readable, 258 absent and unreadable.
        #expect(RouteSliceAdmission.helperTunnels(table: [20], ownIndex: 9, ownUnit: 256, journaledUnits: [256, 257, 258], presence: presence) == [9, 20])
        #expect(RouteSliceAdmission.helperTunnels(table: [20], ownIndex: nil, ownUnit: 256, journaledUnits: [256], presence: presence) == nil)
        presence.unreadableIndex(["utun257"])
        #expect(RouteSliceAdmission.helperTunnels(table: [20], ownIndex: 9, ownUnit: 256, journaledUnits: [256, 257], presence: presence) == nil)
        presence.unreadableIndex(["utun259"])
        #expect(RouteSliceAdmission.helperTunnels(table: [20], ownIndex: 9, ownUnit: 256, journaledUnits: [256, 259], presence: presence) == nil)
    }
}

// MARK: The release executor, with extra table entries

/// A one-shot flag shared by route-double hooks.
private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set(_ new: Bool) { lock.withLock { value = new } }
    func take() -> Bool { lock.withLock { defer { value = false }; return value } }
}

private let profileC = ProfileID(rawValue: "cccccccc-0000-4000-8000-0000000000c3")!

/// A fake serial section over the real applier, ledger and route double:
/// leases are registered in the table directly, never as engines.
private final class ReleaseRig {
    let fixture: EngineFixture
    let network = NetworkOwnership()
    private(set) var leases: [F.Lease] = []
    private var attempts: [LeaseID: AttemptID] = [:]
    private var pushes: [LeaseID: F.Push] = [:]
    private var installed: [LeaseID: [RouteRequest]] = [:]
    var routes: RouteTableDouble { fixture.harness.routes }
    /// The barrier's evidence: attempts proven quiesced, and the interface
    /// poll (absent unless `onPoll` says otherwise).
    var quiesced: Set<NetworkOwnership.Attempt> = []
    var onPoll: ((Int) -> Bool)?
    var evidence: NetworkOwnership.Evidence {
        .init(quiesced: { [self] in quiesced }, interfaceAbsent: { [self] unit in onPoll?(unit) ?? true })
    }

    init(resolvers: [String] = []) throws {
        fixture = try EngineFixture()
        fixture.harness.snapshot.resolvers = resolvers.map(address)
        try fixture.harness.routes.add(defaultRoute)
    }

    /// A journaled engine record for lease `n` that the table does not hold.
    @discardableResult
    func journaledOnly(_ n: Int, _ profile: ProfileID) throws -> NetworkOwnership.Attempt {
        let created = try fixture.lease(profile, n)
        let intent = EngineIntent(leaseID: created.leaseID, attemptID: attempt(n), interfaceUnit: 255 + n, uid: UInt32(33_999 + n),
                                  gid: UInt32(33_999 + n))
        #expect(fixture.coordinator.reserveEngine(intent) == .reserved)
        return .init(leaseID: created.leaseID, attemptID: attempt(n))
    }

    /// Lease `n` with a journaled engine record, tunnel `10 + n`.
    func lease(_ n: Int, _ profile: ProfileID, gateway: String? = nil) throws -> F.Lease {
        let created = try fixture.lease(profile, n)
        let intent = EngineIntent(leaseID: created.leaseID, attemptID: attempt(n), interfaceUnit: 255 + n, uid: UInt32(33_999 + n),
                                  gid: UInt32(33_999 + n))
        #expect(fixture.coordinator.reserveEngine(intent) == .reserved)
        attempts[created.leaseID] = attempt(n)
        return F.Lease(id: created.leaseID, tunnel: UInt32(10 + n), hostV4: address("198.51.100.\(200 + n)"),
                       hostV6: address("2001:db8:9::\(n)"), gateway: address(gateway ?? "2001:db8:ffff::\(n)"))
    }

    func attemptID(_ lease: F.Lease) -> AttemptID { attempts[lease.id]! }

    @discardableResult
    func connect(_ lease: F.Lease, _ push: F.Push) throws -> RouteSliceApplier.Report {
        let metadata = try F.metadata(lease, push)
        let all = leases + [lease]
        let routes = self.routes, snapshot = fixture.harness.snapshot, ledger = fixture.coordinator
        let attemptID = attemptID(lease)
        let result = network.withSection { table -> Result<RouteSliceApplier.Report, RouteSliceApplier.Failure> in
            var applier = RouteSliceApplier(
                leaseID: lease.id, attemptID: attemptID, table: routes, ledger: ledger,
                inputs: {
                    let v4 = try? routes.routes(of: .ipv4), v6 = try? routes.routes(of: .ipv6)
                    return RouteSlicePlan.Input(
                        leaseID: lease.id, metadata: metadata, tunnelIndex: lease.tunnel, helperTunnelInterfaces: Set(all.map(\.tunnel)),
                        helperTunnelHosts: all.flatMap { [$0.hostV4, $0.hostV6] }, localNetworks: snapshot.localNetworks(),
                        systemResolvers: snapshot.systemResolvers(), kernelRoutes: v4.flatMap { a in v6.map { a + $0 } },
                        journaledProtections: ledger.allProtectionRoutes())
                },
                deadline: ContinuousClock.now.advanced(by: .seconds(10)), now: { ContinuousClock.now }, stopRequested: { false })
            applier.crossLease = table.context(planning: lease.id, gateway: lease.gateway)
            do throws(RouteSliceApplier.Failure) {
                let report = try applier.apply()
                table.commitConnect(leaseID: lease.id, attemptID: attemptID, tunnelIndex: lease.tunnel, metadata: metadata, report: report)
                return .success(report)
            } catch {
                return .failure(error)
            }
        }!
        let report = try result.get()
        leases.append(lease)
        pushes[lease.id] = push
        installed[lease.id] = report.installed
        return report
    }

    /// The interface is gone, and its routes with it; then the release.
    func release(_ lease: F.Lease) throws -> NetworkOwnership.ReleaseOutcome {
        for route in installed[lease.id] ?? [] { try routes.delete(route) }
        let facts = NetworkOwnership.ReleaseFacts(ledger: fixture.coordinator, routes: routes, snapshot: fixture.harness.snapshot)
        let attemptID = attemptID(lease)
        leases.removeAll { $0 == lease }
        return network.release(leaseID: lease.id, attemptID: attemptID, facts: facts, evidence: evidence)
    }

    func journaled(_ lease: F.Lease) -> [Route] { fixture.coordinator.protectionRoutes(leaseID: lease.id, attemptID: attemptID(lease)) }

    func pending(_ lease: F.Lease) -> NetworkOwnership.Attempt { .init(leaseID: lease.id, attemptID: attemptID(lease)) }

    /// Clears the releasing engine's record, then shows admission still
    /// refused: another attempt is still pending.
    func expectBlockedAfterClearing(_ lease: F.Lease, sourceLocation: SourceLocation = #_sourceLocation) throws {
        let coordinator = fixture.coordinator
        #expect(coordinator.clearEngine(leaseID: lease.id, attemptID: attemptID(lease), quarantining: nil), sourceLocation: sourceLocation)
        let other = try fixture.lease(ProfileID(rawValue: "eeeeeeee-0000-4000-8000-0000000000e1")!, 9)
        let intent = EngineIntent(leaseID: other.leaseID, attemptID: attempt(9), interfaceUnit: 300, uid: 34_100, gid: 34_100)
        #expect(coordinator.reserveEngine(intent) == .leaseUnavailable, sourceLocation: sourceLocation)
        #expect(coordinator.currentHealth().mode == .quiescing, sourceLocation: sourceLocation)
    }

    /// A release naming another attempt than the table's, nothing deleted first.
    func release(_ lease: F.Lease, attempt: AttemptID) -> NetworkOwnership.ReleaseOutcome {
        let facts = NetworkOwnership.ReleaseFacts(ledger: fixture.coordinator, routes: routes, snapshot: fixture.harness.snapshot)
        return network.release(leaseID: lease.id, attemptID: attempt, facts: facts, evidence: evidence)
    }
}

private func link(_ text: String, _ lease: F.Lease) -> RouteRequest {
    RouteRequest(prefix: prefix(text), gateway: .link(index: lease.tunnel), interfaceIndex: lease.tunnel, scoped: false)
}

private func hostProtection(_ host: String) -> RouteRequest {
    RouteRequest(prefix: prefix(host + "/32"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
}

@Suite("Network section: the release executor")
struct NetworkReleaseExecutorTests {
    /// A holds its gateway's protection and the resolver's; B's narrower
    /// route also covers the resolver, so it shares that record.
    private func sharedResolver() throws -> (ReleaseRig, F.Lease, F.Lease) {
        let rig = try ReleaseRig(resolvers: ["203.0.113.53"])
        let a = try rig.lease(1, profileA, gateway: "198.51.100.10")
        let b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["198.51.100.0/24", "203.0.113.0/24"]))
        let shared = try rig.connect(b, .init(v4: ["203.0.113.0/25"]))
        // Nothing new: both of A's records are shared, the resolver's now referenced by B too.
        #expect(shared.plan.protections.isEmpty)
        #expect(shared.plan.crossLease?.sharedProtections.map(\.references) == [[a.id], [a.id, b.id]])
        #expect(rig.journaled(a).compactMap(\.request) == [hostProtection("198.51.100.10"), hostProtection("203.0.113.53")])
        return (rig, a, b)
    }

    @Test("release moves the record another lease needs and deletes only the one nobody needs")
    func transfersAndDeletes() throws {
        let (rig, a, b) = try sharedResolver()
        let mark = rig.routes.operations.count, added = adds(rig.routes).count
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: true, takeovers: [.unchanged(b.id)]))
        // The two deletes before the gateway's are A's tunnel routes, gone with its interface.
        #expect(deletes(rig.routes, from: mark).dropFirst(2) == [hostProtection("198.51.100.10")])
        #expect(adds(rig.routes).count == added)
        #expect(rig.journaled(a).isEmpty && rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.53")])
        let table = rig.network.snapshot
        #expect(table.leases.map(\.leaseID) == [b.id])
        #expect(table.view.tunnelRoutes == [.init(owner: b.id, route: link("203.0.113.0/25", b))])
        #expect(table.view.protections == rig.journaled(b).map { .init(holder: b.id, record: $0, references: [b.id]) })
    }

    @Test("a failed transfer stops the release: every record stays with the releasing engine and no route is touched")
    func transferFailureStops() throws {
        let (rig, a, b) = try sharedResolver()
        let before = rig.journaled(a)
        let mark = rig.routes.operations.count, added = adds(rig.routes).count
        rig.fixture.sandbox.fileSystem.inject(.rename, times: 1)
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: []))
        #expect(rig.journaled(a) == before && rig.journaled(b).isEmpty)
        #expect(deletes(rig.routes, from: mark).count == 2 && adds(rig.routes).count == added)
    }

    @Test("a failed deletion stops the release before installs and takeovers, and keeps that record")
    func deletionFailureStops() throws {
        let (rig, a, b) = try sharedResolver()
        rig.routes.failures[.delete(hostProtection("198.51.100.10"))] = .unavailable(errno: EPERM)
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: []))
        #expect(rig.journaled(a).compactMap(\.request) == [hostProtection("198.51.100.10")])
        #expect(rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.53")])
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: hostProtection("198.51.100.10"))))
    }

    /// A owns the prefix B and C also want; both skip it as A's.
    private func contested() throws -> (ReleaseRig, F.Lease, F.Lease, F.Lease) {
        let rig = try ReleaseRig()
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB), c = try rig.lease(3, profileC)
        let push = F.Push(v4: ["198.51.100.0/24"])
        try rig.connect(a, push)
        for lease in [b, c] {
            let report = try rig.connect(lease, push)
            #expect(report.installed.isEmpty && report.plan.crossLease?.skipped == [.init(prefix: prefix("198.51.100.0/24"), reason: .ownedByOtherProfile(a.id))])
        }
        return (rig, a, b, c)
    }

    @Test("takeovers follow connection order: the earliest remaining lease takes the freed prefix")
    func takeoverInOrder() throws {
        let (rig, a, b, c) = try contested()
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: true, takeovers: [.added(b.id, [link("198.51.100.0/24", b)], replanned: false), .unchanged(c.id)]))
        #expect(rig.network.snapshot.view.tunnelRoutes == [.init(owner: b.id, route: link("198.51.100.0/24", b))])
    }

    @Test("when an earlier takeover adds less than planned, a later lease's assumed table no longer holds and it is planned again from verified state")
    func assumesMismatchReplans() throws {
        let (rig, a, b, c) = try contested()
        let routes = rig.routes
        let contestedKey = link("198.51.100.0/24", b)
        let foreign = RouteRequest(prefix: contestedKey.prefix, gateway: .address(address("192.0.2.254")), interfaceIndex: 4, scoped: false)
        // B's add meets a foreign row (EEXIST, never adopted) that is gone by
        // the next dump, so the key is free again when C is planned.
        let armed = Flag()
        routes.onAdd = { request in
            guard request == contestedKey else { return }
            try? routes.add(foreign)
            armed.set(true)
        }
        routes.onRoutes = { if armed.take() { try? routes.delete(foreign) } }
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: true, takeovers: [.added(b.id, [], replanned: false),
                                                         .added(c.id, [link("198.51.100.0/24", c)], replanned: true)]))
        #expect(rig.network.snapshot.view.tunnelRoutes == [.init(owner: c.id, route: link("198.51.100.0/24", c))])
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: link("198.51.100.0/24", c))))
    }

    @Test("a failed tunnel add in a takeover stops the release: cleanup pending, no later takeover, nothing unverified owned")
    func failedTunnelAddStops() throws {
        let (rig, a, b, c) = try contested()
        rig.routes.failures[.add(link("198.51.100.0/24", b))] = .unavailable(errno: EPERM)
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: [.failed(b.id, replanned: false)], pending: [rig.pending(b)]))
        #expect(!rig.routes.operations.contains(.add(link("198.51.100.0/24", c))))
        #expect(rig.network.snapshot.view.tunnelRoutes.isEmpty)
        // The tunnel-route owner stays pending after the releasing engine clears.
        try rig.expectBlockedAfterClearing(a)
    }

    @Test("a tunnel addition that does not read back is not published as owned, and the release stops")
    func unverifiedTunnelAddStops() throws {
        let (rig, a, b, c) = try contested()
        let routes = rig.routes
        let added = link("198.51.100.0/24", b)
        // The add returns success, but the row is gone by the readback.
        let armed = Flag()
        routes.onAdd = { request in if request == added { armed.set(true) } }
        routes.onRoutes = { if armed.take() { try? routes.delete(added) } }
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: [.failed(b.id, replanned: false)], pending: [rig.pending(b)]))
        #expect(!rig.routes.rows.contains(RouteTableDouble.row(for: added)))
        #expect(rig.network.snapshot.view.tunnelRoutes.isEmpty)
        #expect(!rig.routes.operations.contains(.add(link("198.51.100.0/24", c))))
    }

    @Test("a failed protection install in a takeover leaves its intent record, keeps cleanup pending and runs no later takeover")
    func failedProtectionInstallStops() throws {
        let rig = try ReleaseRig(resolvers: ["203.0.113.53"])
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB), c = try rig.lease(3, profileC)
        try rig.connect(a, .init(v4: ["203.0.113.0/24", "198.51.100.0/24"]))
        try rig.connect(b, .init(v4: ["203.0.113.0/24"]))
        try rig.connect(c, .init(v4: ["198.51.100.0/24"]))
        // Nobody covers the resolver once A is gone, so its record is deleted;
        // B's takeover must install it again first, and that add fails.
        rig.routes.failures[.add(hostProtection("203.0.113.53"))] = .unavailable(errno: EPERM)
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: [.failed(b.id, replanned: false)], pending: [rig.pending(b)]))
        #expect(rig.journaled(b).map(\.phase) == [.intent] && rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.53")])
        #expect(!rig.routes.operations.contains(.add(link("203.0.113.0/24", b))))
        #expect(!rig.routes.operations.contains(.add(link("198.51.100.0/24", c))))
        #expect(rig.network.snapshot.view.tunnelRoutes.isEmpty && rig.network.snapshot.view.protections.isEmpty)
        // The protection holder's intent stays pending after the releasing engine clears.
        try rig.expectBlockedAfterClearing(a)
    }

    /// A holds nothing; B's gateway is inside A's prefix, so B holds a
    /// protection that only A's route makes necessary: A's release deletes a
    /// record another lease holds.
    private func gatewayCoveredByReleaser() throws -> (ReleaseRig, F.Lease, F.Lease) {
        let rig = try ReleaseRig()
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB, gateway: "203.0.113.20")
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["198.51.100.0/24"]))
        #expect(rig.journaled(a).isEmpty && rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.20")])
        return (rig, a, b)
    }

    @Test("a releaser holding no protection still meets the barrier when its release would write another holder's record")
    func barrierCoversOtherHolders() throws {
        let (rig, a, b) = try gatewayCoveredByReleaser()
        let unproven = try rig.journaledOnly(3, profileC)
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(deletes(rig.routes, from: mark).count == 1)
        #expect(rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.20")])
        #expect(rig.fixture.coordinator.currentHealth().mode == .quiescing)
        // With the journaled attempt proven quiesced, the release goes ahead.
        rig.quiesced = [unproven]
        #expect(rig.network.release(leaseID: a.id, attemptID: rig.attemptID(a),
                                    facts: .init(ledger: rig.fixture.coordinator, routes: rig.routes, snapshot: rig.fixture.harness.snapshot),
                                    evidence: rig.evidence).clean)
        #expect(deletes(rig.routes, from: mark).dropFirst() == [hostProtection("203.0.113.20")])
        #expect(rig.journaled(b).isEmpty)
    }

    @Test("a journaled attempt appearing between the poll and the section is caught by the revalidation: nothing is written")
    func barrierRevalidatesInSection() throws {
        let (rig, a, b) = try gatewayCoveredByReleaser()
        rig.quiesced = [try rig.journaledOnly(3, profileC)]
        // While the barrier polls, another engine is journaled.
        var added = false
        rig.onPoll = { _ in
            if !added { added = true; _ = try? rig.journaledOnly(4, ProfileID(rawValue: "dddddddd-0000-4000-8000-0000000000d4")!) }
            return true
        }
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(added && deletes(rig.routes, from: mark).count == 1)
        #expect(rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.20")])
        #expect(rig.network.snapshot.leases.map(\.leaseID) == [a.id, b.id])
    }

    @Test("pending marks are published inside the transaction: a section entered right after it sees them")
    func marksVisibleToNextEntry() throws {
        let (rig, a, b, _) = try contested()
        rig.routes.failures[.add(link("198.51.100.0/24", b))] = .unavailable(errno: EPERM)
        let coordinator = rig.fixture.coordinator, network = rig.network
        let seen = Flag(), entered = Flag(), armed = Flag()
        armed.set(true)
        // Armed inside the release transaction (its first route dump), so it
        // runs the moment that transaction leaves the section.
        rig.routes.onRoutes = {
            guard armed.take() else { return }
            network.runOnceAfterNextTransaction {
                _ = network.withSection { _ in
                    entered.set(true)
                    seen.set(coordinator.currentHealth().mode == .quiescing)
                }
            }
        }
        let outcome = try rig.release(a)
        #expect(entered.take())
        #expect(outcome.pending == [rig.pending(b)])
        #expect(seen.take())
    }

    @Test("a stale release for an older attempt changes nothing: the newer attempt's routes, ownership and references stay")
    func staleReleaseRejected() throws {
        let (rig, a, b) = try sharedResolver()
        let before = rig.network.snapshot
        let mark = rig.routes.operations.count
        #expect(rig.release(b, attempt: attempt(9)) == .init(clean: false, takeovers: []))
        #expect(rig.network.snapshot == before)
        #expect(rig.network.snapshot.view.protections.map(\.references) == [[a.id], [a.id, b.id]])
        #expect(rig.routes.operations.count == mark)
    }

    @Test("a record kept pending defers every takeover: nothing is added or deleted, and cleanup stays pending")
    func deferredExecutesNothing() throws {
        let rig = try ReleaseRig(resolvers: ["203.0.113.53"])
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["198.51.100.0/24", "203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["198.51.100.0/24"]))
        // A row on B's tunnel that no lease owns still covers the resolver.
        try rig.routes.add(link("203.0.113.0/25", b))
        let mark = rig.routes.operations.count
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: [.deferred(b.id)]))
        // Only A's own tunnel routes went, with its interface.
        #expect(!rig.routes.operations.dropFirst(mark).contains { if case .add = $0 { true } else { false } })
        #expect(deletes(rig.routes, from: mark) == [link("198.51.100.0/24", a), link("203.0.113.0/24", a)])
        #expect(rig.journaled(b).compactMap(\.request) == [hostProtection("203.0.113.53")])
        #expect(rig.network.snapshot.view.tunnelRoutes.isEmpty)
    }

    @Test("beside other leases, a record the table does not track is kept, fail closed")
    func untrackedRecordKept() throws {
        let (rig, a, _) = try sharedResolver()
        let stray = Route(destination: "203.0.113.99/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
                          interfaceIndex: 4, scoped: false, phase: .intent)
        #expect(rig.fixture.coordinator.updateProtectionRoutes(leaseID: a.id, attemptID: rig.attemptID(a), routes: rig.journaled(a) + [stray]))
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(rig.journaled(a).count == 3 && deletes(rig.routes, from: mark).count == 2)
    }
}

// MARK: Two-phase startup recovery

private let recordedAttempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000005")!

private func record(_ destination: String, phase: Route.Phase = .applied) -> Route {
    Route(destination: destination, gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: 4, scoped: false, phase: phase)
}

private func routeJSON(_ route: Route) -> String {
    "{\"destination\":\"\(route.destination)\",\"gateway\":\"192.0.2.1\",\"gatewayKind\":\"address\",\"gatewayScope\":0,"
        + "\"interfaceIndex\":4,\"phase\":\"\(route.phase.rawValue)\",\"scoped\":false}"
}

/// Engines the previous helper left: lease `n` on unit `255 + n`.
private func journal(_ engines: [(n: Int, profile: ProfileID, routes: [Route])]) -> String {
    let leases = engines.map { engine in
        let network = engine.routes.isEmpty ? "" : ",\"network\":{\"protectionRoutes\":[\(engine.routes.map(routeJSON).joined(separator: ","))]}"
        let uid = 33_999 + engine.n
        let record = "{\"attemptID\":\"\(recordedAttempt.rawValue)\",\"engineGID\":\(uid),\"engineUID\":\(uid),\"interfaceUnit\":\(255 + engine.n)\(network)}"
        return "{\"createOperationID\":\"\(operationID(engine.n).rawValue)\",\"engine\":\(record),\"leaseID\":\"\(syntheticLeaseID(engine.n).rawValue)\","
            + "\"phase\":\"active\",\"profileID\":\"\(engine.profile.rawValue)\"}"
    }
    return "{\"leases\":[\(leases.joined(separator: ","))],\"mode\":\"active\",\"schemaVersion\":5,\"tombstones\":[]}"
}

private func startHelper(_ text: String, _ harness: EngineHarness, leases: [Int]) throws -> (LeaseStoreSandbox, LeaseCoordinator) {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    for n in leases { try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + syntheticLeaseID(n).rawValue) }
    try sandbox.writeJournal(text)
    let coordinator = LeaseCoordinator(root: sandbox.root, expectedOwnerUID: getuid(), random: sandbox.random,
                                       fileSystem: sandbox.fileSystem, engineEnvironment: harness.environment())
    return (sandbox, coordinator)
}

private func engine(_ sandbox: LeaseStoreSandbox, _ n: Int) throws -> LeaseJournalSnapshot.Engine? {
    try journalSnapshot(sandbox).leases.first { $0.leaseID == syntheticLeaseID(n) }?.engine
}

@Suite("Network section: two-phase startup recovery")
struct TwoPhaseRecoveryTests {
    @Test("one journaled interface still present keeps every protection of every engine; an engine holding none is cleared")
    func survivingInterfaceKeepsEverything() throws {
        let harness = EngineHarness()
        harness.presence.answer { name in name == "utun257" ? .present : .absent }
        let first = record("203.0.113.9/32"), second = record("203.0.113.10/32")
        for route in [first, second] { try harness.routes.add(try #require(route.request)) }
        let (sandbox, coordinator) = try startHelper(
            journal([(1, profileA, [first]), (2, profileB, [second]), (3, profileC, [])]), harness, leases: [1, 2, 3])
        #expect(!harness.routes.operations.contains { if case .delete = $0 { true } else { false } })
        #expect(harness.routes.rows.count == 2)
        #expect(try engine(sandbox, 1)?.network?.protectionRoutes == [first])
        #expect(try engine(sandbox, 2)?.network?.protectionRoutes == [second])
        #expect(try engine(sandbox, 3) == nil)
        #expect(coordinator.currentHealth().mode == .quiescing)
        // Every interface was checked before anything was deleted.
        #expect(Set(harness.presence.observed) == ["utun256", "utun257", "utun258"])
    }

    @Test("after a partial recovery, a per-lease retry deletes nothing while another journaled interface survives; once it is gone, retries clean both")
    func retryHonoursBarrier() async throws {
        let harness = EngineHarness()
        harness.presence.answer { name in name == "utun256" ? .present : .absent }
        let first = record("203.0.113.9/32"), second = record("203.0.113.10/32")
        for route in [first, second] { try harness.routes.add(try #require(route.request)) }
        let (sandbox, coordinator) = try startHelper(journal([(1, profileA, [first]), (2, profileB, [second])]), harness, leases: [1, 2])
        let supervisor = coordinator.engineSupervisor
        func retry(_ n: Int) async throws {
            supervisor.recoverJournaledEngine(leaseID: syntheticLeaseID(n), record: try #require(try engine(sandbox, n)))
            _ = await eventually { !supervisor.hasActiveEngines }
        }
        // B's own interface is absent, but A's survives: nothing is deleted.
        try await retry(2)
        #expect(!harness.routes.operations.contains { if case .delete = $0 { true } else { false } })
        #expect(try engine(sandbox, 2)?.network?.protectionRoutes == [second])
        #expect(try engine(sandbox, 1)?.network?.protectionRoutes == [first])
        #expect(coordinator.currentHealth().mode == .quiescing)
        harness.presence.answer { _ in .absent }
        // A is proven quiesced by its own retry first; then B's retry may clean.
        try await retry(1)
        try await retry(2)
        #expect(harness.routes.rows.isEmpty)
        #expect(try engine(sandbox, 1) == nil && engine(sandbox, 2) == nil)
        #expect(coordinator.currentHealth().mode == .active)
    }

    @Test("a retry deletes nothing while another journaled engine's sweep failed, though its interface is absent; once quiesced, retries clean")
    func retryRequiresQuiescedEvidence() async throws {
        let harness = EngineHarness()
        // A (unit 256, UID 34000) keeps a process its sweep cannot end.
        harness.processes.setSurvivors([4_243], for: 34_000)
        harness.processes.stubbornSurvivors = true
        let first = record("203.0.113.9/32"), second = record("203.0.113.10/32")
        for route in [first, second] { try harness.routes.add(try #require(route.request)) }
        let (sandbox, coordinator) = try startHelper(journal([(1, profileA, [first]), (2, profileB, [second])]), harness, leases: [1, 2])
        let supervisor = coordinator.engineSupervisor
        func retry(_ n: Int) async throws {
            supervisor.recoverJournaledEngine(leaseID: syntheticLeaseID(n), record: try #require(try engine(sandbox, n)))
            _ = await eventually { !supervisor.hasActiveEngines }
        }
        try await retry(2)
        #expect(!harness.routes.operations.contains { if case .delete = $0 { true } else { false } })
        #expect(try engine(sandbox, 2)?.network?.protectionRoutes == [second])
        #expect(coordinator.currentHealth().mode == .quiescing)
        harness.processes.setSurvivors([], for: 34_000)
        try await retry(1)
        try await retry(2)
        #expect(harness.routes.rows.isEmpty)
        #expect(try engine(sandbox, 1) == nil && engine(sandbox, 2) == nil)
        #expect(coordinator.currentHealth().mode == .active)
    }

    @Test("with every interface gone, the guarded cleanup runs over every record: a matching applied one goes, an ambiguous one stays")
    func everyInterfaceGone() throws {
        let harness = EngineHarness()
        let applied = record("203.0.113.9/32"), ambiguous = record("203.0.113.10/32", phase: .intent)
        for route in [applied, ambiguous] { try harness.routes.add(try #require(route.request)) }
        let (sandbox, coordinator) = try startHelper(journal([(1, profileA, [applied]), (2, profileB, [ambiguous])]), harness, leases: [1, 2])
        #expect(deletes(harness.routes) == [try #require(applied.request)])
        #expect(harness.routes.rows == [RouteTableDouble.row(for: try #require(ambiguous.request))])
        #expect(try engine(sandbox, 1) == nil)
        #expect(try engine(sandbox, 2)?.network?.protectionRoutes == [ambiguous])
        #expect(coordinator.currentHealth().mode == .quiescing)
    }

    @Test("with every interface gone and every record matching, every engine is cleared and admission reopens")
    func everyEngineCleared() throws {
        let harness = EngineHarness()
        let first = record("203.0.113.9/32"), second = record("203.0.113.10/32")
        for route in [first, second] { try harness.routes.add(try #require(route.request)) }
        let (sandbox, coordinator) = try startHelper(journal([(1, profileA, [first]), (2, profileB, [second])]), harness, leases: [1, 2])
        #expect(harness.routes.rows.isEmpty)
        #expect(try engine(sandbox, 1) == nil && engine(sandbox, 2) == nil)
        #expect(coordinator.currentHealth().mode == .active)
    }
}
#endif
