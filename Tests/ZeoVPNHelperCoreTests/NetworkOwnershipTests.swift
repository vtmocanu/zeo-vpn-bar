import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M2 step 3a: the serial network section, the single-lease path through it,
// the release executor (exercised with extra table entries) and two-phase
// startup recovery. Several engines through the supervisor are in
// `RouteSliceMultiLeaseTests`. Doubles only; documentation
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

@Suite("Network section: monotonic waits")
struct NetworkSectionMonotonicWaitTests {
    @Test("a relative timed wait ends near its timeout, and a broadcast wakes it early")
    func relativeWait() {
        let condition = MonotonicCondition()
        var began = ContinuousClock.now
        condition.withLock { condition.wait(for: .milliseconds(100)) }
        var waited = began.duration(to: .now)
        // Spurious wakeups may end it early; never late beyond scheduling slack.
        #expect(waited < .seconds(2))

        // Every field is read and written only under the condition's lock.
        final class Shared: @unchecked Sendable { var ready = false, wake = false, woke = false }
        let shared = Shared()
        Thread {
            condition.withLock {
                // Announced under the lock: the lock is released only inside wait.
                shared.ready = true
                let limit = ContinuousClock.now.advanced(by: .seconds(30))
                while !shared.wake, ContinuousClock.now < limit {
                    condition.wait(for: ContinuousClock.now.duration(to: limit))
                }
                shared.woke = shared.wake
            }
        }.start()
        while !condition.withLock({ shared.ready }) { usleep(1_000) }
        began = .now
        condition.withLock {
            shared.wake = true
            condition.broadcast()
        }
        while !condition.withLock({ shared.woke }), began.duration(to: .now) < .seconds(5) { usleep(1_000) }
        waited = began.duration(to: .now)
        #expect(condition.withLock { shared.woke } && waited < .seconds(1))
        condition.withLock { condition.wait(for: .zero) }
    }

    @Test("a waiter without a deadline wakes when the holder releases the section")
    func untimedWaiterWakes() async throws {
        let network = NetworkOwnership()
        let gate = Gate()
        await holdSection(network, until: gate)
        let ran = Locked(false)
        Thread { if network.withSection({ _ in true }) == true { ran.set(true) } }.start()
        #expect(await eventually { network.waitingCount == 1 })
        try await Task.sleep(for: .milliseconds(100))
        #expect(!ran.value)
        gate.release()
        #expect(await eventually { ran.value })
    }

    @Test("the section and the DNS driver never wait on a wall-clock deadline")
    func noWallClockWaits() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        for file in ["Sources/ZeoVPNHelper/Networking/NetworkOwnership.swift", "Sources/ZeoVPNHelper/Engine/DNSDriver.swift"] {
            let text = try String(contentsOf: root.appendingPathComponent(file), encoding: .utf8)
            #expect(!text.contains("NSCondition") && !text.contains("Date("), "\(file)")
        }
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

private let defaultRoute = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let protection = RouteRequest(prefix: prefix("203.0.113.1/32"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let gatewayNet = RouteRequest(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
private let otherNet = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)

private func routedMetadata() throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
        dnsServers: [address("198.51.100.53")], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: [prefix("203.0.113.0/24"), prefix("198.51.100.0/25")], ipv4SplitExclude: [], ipv6SplitInclude: [],
        ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: [])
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
            leaseID: lease.leaseID, metadata: try routedMetadata(), leftOutRoutes: [], addedRoutes: [], tunnelIndex: 9, helperTunnelInterfaces: [9],
            helperTunnelHosts: [address("198.51.100.200")], localNetworks: [], systemResolvers: [],
            kernelRoutes: [RouteTableDouble.row(for: defaultRoute)], journaledProtections: []))
        #expect(adds(routes) == [defaultRoute] + legacy.protections.compactMap(\.request) + legacy.tunnelRoutes)
        #expect(legacy.tunnelRoutes == [gatewayNet, otherNet] && legacy.protections.compactMap(\.request) == [protection])
        let journaled = try #require(try fixture.journalEngine(lease)?.network?.protectionRoutes)
        #expect(journaled == legacy.protections.map { var r = $0; r.phase = .applied; return r })
        let expected = try EngineNetworkReport(
            installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1, skipped: [],
            skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 0, failure: nil,
            // A pushed server with no domain: nothing to publish (M3 D5).
            dns: .notApplied)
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
        ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: address("198.51.100.177"), overflow: [])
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
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: [])))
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
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: [])))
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
    let network: NetworkOwnership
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

    /// Re-pointing stays off unless a test turns it on (production turns it on
    /// for `Repoint.executable` re-points), so the default exercises the path
    /// for re-points that cannot run.
    init(resolvers: [String] = [], repointsEnabled: Bool = false) throws {
        network = NetworkOwnership(repointsEnabled: repointsEnabled)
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
                        leaseID: lease.id, metadata: metadata, leftOutRoutes: push.leftOut.map(F.prefix), addedRoutes: push.added.map(F.prefix), tunnelIndex: lease.tunnel,
                        helperTunnelInterfaces: Set(all.map(\.tunnel)),
                        helperTunnelHosts: all.flatMap { [$0.hostV4, $0.hostV6] }, localNetworks: snapshot.localNetworks(),
                        systemResolvers: snapshot.systemResolvers(), kernelRoutes: v4.flatMap { a in v6.map { a + $0 } },
                        journaledProtections: ledger.allProtectionRoutes())
                },
                deadline: ContinuousClock.now.advanced(by: .seconds(10)), now: { ContinuousClock.now }, stopRequested: { false })
            applier.crossLease = table.context(planning: lease.id, gateway: lease.gateway)
            // As the supervisor wires it: holders' attempts, and verified re-points and protections kept on failure.
            applier.repointsEnabled = network.repointsEnabled
            applier.holderAttempts = Dictionary(table.attempts.map { ($0.leaseID, $0.attemptID) }, uniquingKeysWith: { first, _ in first })
            var repointed: [RouteSliceApplier.Repoint] = []
            var protected: [RouteSlicePlan.CrossLeasePlan.PlannedProtection] = []
            do throws(RouteSliceApplier.Failure) {
                let report = try applier.apply(repointed: &repointed, protected: &protected)
                table.commitConnect(leaseID: lease.id, attemptID: attemptID, tunnelIndex: lease.tunnel, metadata: metadata,
                                    leftOutRoutes: push.leftOut.map(F.prefix), addedRoutes: push.added.map(F.prefix), report: report)
                return .success(report)
            } catch {
                table.adopt(repointed: repointed, planned: false)
                table.adopt(shared: [], new: protected)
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
        let left = RouteTableDouble.row(for: hostProtection("198.51.100.10"))
        #expect(rig.routes.rows.contains(left))
        // A retry while B stays: nothing as long as the row stands, clean once it has gone.
        let kept = rig.journaled(b)
        #expect(!rig.release(a, attempt: rig.attemptID(a)).clean && rig.routes.rows.contains(left))
        rig.routes.drop(left)
        #expect(rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a).isEmpty)
        #expect(rig.journaled(b) == kept && rig.network.snapshot.leases.map(\.leaseID) == [b.id])
    }

    /// Two protections that nobody needs once A leaves: the resolver's, and the one of a gateway, A's own or B's.
    private func twoToDelete(ofB: Bool) throws -> (ReleaseRig, F.Lease, F.Lease) {
        let rig = try ReleaseRig(resolvers: ["198.51.100.53"])
        let b = try rig.lease(2, profileB, gateway: ofB ? "198.51.100.10" : nil), a = try rig.lease(1, profileA, gateway: ofB ? nil : "198.51.100.10")
        try rig.connect(b, .init(v4: ["203.0.113.128/25"]))
        try rig.connect(a, .init(v4: ["198.51.100.0/25"]))
        #expect(Set(rig.journaled(a).compactMap(\.request)) == (ofB ? [hostProtection("198.51.100.53")] : [hostProtection("198.51.100.53"), hostProtection("198.51.100.10")]))
        #expect(rig.journaled(b).compactMap(\.request) == (ofB ? [hostProtection("198.51.100.10")] : []))
        return (rig, a, b)
    }

    @Test("a removal that does not finish stops no other one, whoever holds it, and a retry is clean once the routes have gone, also while B stays",
          arguments: [["198.51.100.53"], ["198.51.100.10"], ["198.51.100.53", "198.51.100.10"]], [false, true])
    func everyDeletionIsTried(failing: [String], ofB: Bool) throws {
        let (rig, a, b) = try twoToDelete(ofB: ofB)
        let all = ["198.51.100.53", "198.51.100.10"].map(hostProtection), refused = failing.map(hostProtection)
        for request in refused { rig.routes.failures[.delete(request)] = .unavailable(errno: EPERM) }
        let heldByB = ofB && failing.contains("198.51.100.10"), heldByA = !ofB || failing.contains("198.51.100.53")
        let outcome = try rig.release(a)
        #expect(outcome == .init(clean: false, takeovers: [], pending: heldByB ? [rig.pending(b)] : []))
        for request in all {
            #expect(deletes(rig.routes).filter { $0 == request }.count == 1)
            #expect(rig.routes.rows.contains(RouteTableDouble.row(for: request)) == refused.contains(request))
        }
        let left = rig.journaled(a) + rig.journaled(b)
        #expect(Set(left.compactMap(\.request)) == Set(refused) && left.allSatisfy { $0.phase == .removing })
        // Nothing is deleted a second time, and the rows that stand keep their holder's record.
        #expect(rig.release(a, attempt: rig.attemptID(a)).clean == !heldByA)
        #expect(Set((rig.journaled(a) + rig.journaled(b)).compactMap(\.request)) == Set(refused))
        for request in refused { rig.routes.drop(RouteTableDouble.row(for: request)) }
        #expect(rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a).isEmpty && rig.journaled(b).isEmpty)
        #expect(all.allSatisfy { request in deletes(rig.routes).filter { $0 == request }.count == 1 })
        #expect(rig.network.snapshot.leases.map(\.leaseID) == [b.id])
    }

    @Test("the only VPN leaves: a removal without an answer stops no other one, and a retry is clean once that route has gone", arguments: [0, 1])
    func lastVPNTriesEveryDeletion(failing: Int) throws {
        let rig = try ReleaseRig(resolvers: ["198.51.100.53", "198.51.100.55"]), a = try rig.lease(1, profileA)
        try rig.connect(a, .init(v4: ["198.51.100.0/25"]))
        let records = rig.journaled(a), requests = records.compactMap(\.request), open = records[failing], gone = records[1 - failing]
        #expect(Set(requests) == [hostProtection("198.51.100.53"), hostProtection("198.51.100.55")])
        rig.routes.failures[.delete(open.request!)] = .timedOut
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(requests.allSatisfy { request in deletes(rig.routes).filter { $0 == request }.count == 1 })
        #expect(rig.journaled(a) == [open.settled(.removing)])
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: open.request!)))
        #expect(!rig.routes.rows.contains(RouteTableDouble.row(for: gone.request!)))
        // The one that stands is not deleted a second time.
        #expect(!rig.release(a, attempt: rig.attemptID(a)).clean)
        rig.routes.drop(RouteTableDouble.row(for: open.request!))
        #expect(rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a).isEmpty)
        #expect(requests.allSatisfy { request in deletes(rig.routes).filter { $0 == request }.count == 1 })
    }

    @Test("the only VPN leaves: past the limit the first removal that does not finish is the last one, and a retry does the other")
    func lastVPNKeepsTheLimit() throws {
        let rig = try ReleaseRig(resolvers: ["198.51.100.53", "198.51.100.55"]), a = try rig.lease(1, profileA)
        try rig.connect(a, .init(v4: ["198.51.100.0/25"]))
        let records = rig.journaled(a)
        rig.routes.failures[.delete(records[0].request!)] = .timedOut
        try rig.routes.delete(link("198.51.100.0/25", a))
        var facts = NetworkOwnership.ReleaseFacts(ledger: rig.fixture.coordinator, routes: rig.routes, snapshot: rig.fixture.harness.snapshot)
        facts.removalTime = .zero
        #expect(!rig.network.release(leaseID: a.id, attemptID: rig.attemptID(a), facts: facts, evidence: rig.evidence).clean)
        #expect(rig.journaled(a) == [records[0].settled(.removing), records[1]])
        #expect(!rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a) == [records[0].settled(.removing)])
    }

    @Test("a removal that could not be written down leaves its route alone; the other one goes, and a retry is clean once that route has gone too")
    func unwrittenIntentIsPrunedOnceAbsent() throws {
        let (rig, a, b) = try twoToDelete(ofB: false)
        let first = rig.journaled(a)[0], second = rig.journaled(a)[1]
        rig.fixture.sandbox.fileSystem.inject(.rename, times: 1)
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(rig.journaled(a) == [first] && first.phase == .applied)
        #expect(!deletes(rig.routes).contains(first.request!) && deletes(rig.routes).contains(second.request!))
        #expect(!rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a) == [first])
        #expect(!deletes(rig.routes).contains(first.request!))
        rig.routes.drop(RouteTableDouble.row(for: first.request!))
        #expect(rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a).isEmpty)
        #expect(rig.network.snapshot.leases.map(\.leaseID) == [b.id])
    }

    @Test("after the limit a removal that does not finish is the last one; without a failure the limit ends nothing", arguments: [true, false])
    func removalsEndAtTheLimit(fails: Bool) throws {
        let (rig, a, _) = try twoToDelete(ofB: false)
        let records = rig.journaled(a)
        if fails { rig.routes.failures[.delete(records[0].request!)] = .timedOut }
        let facts = NetworkOwnership.ReleaseFacts(ledger: rig.fixture.coordinator, routes: rig.routes, snapshot: rig.fixture.harness.snapshot)
        let left = NetworkOwnership.removeProtections(Set(records.map(\.key)), holder: rig.pending(a), facts: facts, limit: .now)
        #expect(left == (fails ? [records[0].settled(.removing), records[1]] : []) && rig.journaled(a) == left)
        #expect(deletes(rig.routes).contains(records[1].request!) == !fails)
    }

    @Test("past the limit a failure at one holder leaves the next one alone: nothing of it is written, it is not pending, and the release is not clean")
    func limitHoldsAcrossHolders() throws {
        let (rig, a, b) = try twoToDelete(ofB: true)
        let ofA = rig.journaled(a)[0], ofB = rig.journaled(b)[0]
        for record in [ofA, ofB] { rig.routes.failures[.delete(record.request!)] = .timedOut }
        for route in [link("198.51.100.0/25", a)] { try rig.routes.delete(route) }
        var facts = NetworkOwnership.ReleaseFacts(ledger: rig.fixture.coordinator, routes: rig.routes, snapshot: rig.fixture.harness.snapshot)
        facts.removalTime = .zero
        let outcome = rig.network.release(leaseID: a.id, attemptID: rig.attemptID(a), facts: facts, evidence: rig.evidence)
        let tried = [ofA, ofB].filter { deletes(rig.routes).contains($0.request!) }
        #expect(tried.count == 1)
        #expect(outcome == .init(clean: false, takeovers: [], pending: tried == [ofB] ? [rig.pending(b)] : []))
        #expect(rig.journaled(a) == [tried == [ofA] ? ofA.settled(.removing) : ofA])
        #expect(rig.journaled(b) == [tried == [ofB] ? ofB.settled(.removing) : ofB])
    }

    @Test("two old protections, one look: both are tried although the first does not finish", arguments: [0, 1])
    func followTriesEveryDeletion(failing: Int) throws {
        let rig = try ReleaseRig(resolvers: ["198.51.100.53", "198.51.100.55"]), a = try rig.lease(1, profileA)
        try rig.connect(a, .init(v4: ["198.51.100.0/25"]))
        let old = rig.journaled(a), open = old[failing]
        #expect(Set(old.compactMap(\.request)) == [hostProtection("198.51.100.53"), hostProtection("198.51.100.55")])
        rig.routes.failures[.delete(open.request!)] = .timedOut
        rig.fixture.harness.snapshot.resolvers = [address("198.51.100.54")]
        let facts = NetworkOwnership.ReleaseFacts(ledger: rig.fixture.coordinator, routes: rig.routes, snapshot: rig.fixture.harness.snapshot)
        let followed = rig.network.withSection { $0.follow(facts: facts, helperTunnels: [a.tunnel], observer: rig.pending(a)) }
        #expect(followed == .init(settled: 1, unresolvedHolders: [rig.pending(a)]))
        #expect(deletes(rig.routes).count == 2 && Set(deletes(rig.routes)) == Set(old.compactMap(\.request)))
        #expect(rig.journaled(a).map(\.phase) == [.removing, .applied] && rig.journaled(a).first?.key == open.key)
        #expect(rig.network.snapshot.view.protections.map(\.record) == [rig.journaled(a)[1]])
    }

    @Test("a VPN leaves with a tracked and an untracked record, both without a route: both go, and the next VPN is planned")
    func untrackedBesideTracked() throws {
        let (rig, a, b) = try twoToDelete(ofB: false)
        let tracked = rig.journaled(a)
        let untracked = Route(destination: "203.0.113.53/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
                              interfaceIndex: 4, scoped: false, phase: .intent)
        #expect(rig.fixture.coordinator.updateProtectionRoutes(leaseID: a.id, attemptID: rig.attemptID(a), routes: tracked + [untracked]))
        rig.routes.drop(RouteTableDouble.row(for: tracked[0].request!))
        // One stands and keeps its record; the view has none of A's either way.
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(rig.journaled(a) == [tracked[1]] && rig.network.snapshot.view.protections.isEmpty)
        rig.routes.drop(RouteTableDouble.row(for: tracked[1].request!))
        #expect(rig.release(a, attempt: rig.attemptID(a)).clean && rig.journaled(a).isEmpty)
        // As the supervisor does after a clean release: until then no VPN is admitted.
        #expect(rig.fixture.coordinator.clearEngine(leaseID: a.id, attemptID: rig.attemptID(a), quarantining: nil))
        let c = try rig.lease(3, profileC)
        #expect(try rig.connect(c, .init(v4: ["198.51.100.0/25"])).installed == [link("198.51.100.0/25", c)])
        #expect(rig.journaled(c).compactMap(\.request) == [hostProtection("198.51.100.53")])
        #expect(rig.network.snapshot.leases.map(\.leaseID) == [b.id, c.id])
    }

    @Test("a key whose removal is still open goes to nobody, though it is empty: a VPN that stays does not take it over")
    func openRemovalIsNoFreeKey() throws {
        let rig = try ReleaseRig()
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        let host = "203.0.113.53/32", other = "198.51.100.0/25"
        try rig.connect(a, .init(v4: [host, other]))
        try rig.connect(b, .init(v4: [host, other, "203.0.113.128/25"]))
        let open = Route(destination: host, gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 4,
                         scoped: false, phase: .removing)
        #expect(rig.fixture.coordinator.updateProtectionRoutes(leaseID: b.id, attemptID: rig.attemptID(b), routes: [open]))
        // The write that would prune it fails.
        rig.fixture.sandbox.fileSystem.inject(.rename, times: 1)
        let outcome = try rig.release(a)
        #expect(outcome.takeovers == [.added(b.id, [link(other, b)], replanned: false)])
        #expect(!adds(rig.routes).contains(link(host, b)) && rig.journaled(b) == [open])
        let facts = NetworkOwnership.ReleaseFacts(ledger: rig.fixture.coordinator, routes: rig.routes, snapshot: rig.fixture.harness.snapshot)
        #expect(NetworkOwnership.pruneRemoved(holder: rig.pending(b), facts: facts).isEmpty && rig.journaled(b).isEmpty)
    }

    @Test("a delete without an answer, and then a row like ours from somebody else: it is never deleted; its record goes once the key is empty")
    func identicalRowAfterTimeout() throws {
        let (rig, a, _) = try sharedResolver()
        let request = hostProtection("198.51.100.10"), row = RouteTableDouble.row(for: request), routes = rig.routes
        let holder = rig.pending(a), key = rig.journaled(a)[0].key, keptRecord = rig.journaled(a)[1]
        let facts = NetworkOwnership.ReleaseFacts(ledger: rig.fixture.coordinator, routes: routes, snapshot: rig.fixture.harness.snapshot)
        routes.failures[.delete(request)] = .timedOut
        #expect(NetworkOwnership.removeProtections([key], holder: holder, facts: facts, limit: .now).map(\.phase) == [.removing])
        // The delete took effect late, and another writer put the same row there.
        routes.drop(row)
        #expect(!routes.rows.contains(row))
        routes.place(row)
        routes.failures[.delete(request)] = nil
        let mark = routes.operations.count
        #expect(NetworkOwnership.removeProtections([key], holder: holder, facts: facts, limit: .now).map(\.phase) == [.removing])
        #expect(NetworkOwnership.pruneRemoved(holder: holder, facts: facts).map(\.phase) == [.removing, .applied])
        #expect(deletes(routes, from: mark).isEmpty && routes.rows.contains(row))
        routes.drop(row)
        #expect(NetworkOwnership.pruneRemoved(holder: holder, facts: facts) == [keptRecord] && rig.journaled(a) == [keptRecord])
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

    @Test("beside other leases, a record the table does not track is kept while its route stands, fail closed")
    func untrackedRecordKept() throws {
        let (rig, a, _) = try sharedResolver()
        let stray = Route(destination: "203.0.113.99/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
                          interfaceIndex: 4, scoped: false, phase: .intent)
        #expect(rig.fixture.coordinator.updateProtectionRoutes(leaseID: a.id, attemptID: rig.attemptID(a), routes: rig.journaled(a) + [stray]))
        try rig.routes.add(#require(stray.request))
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
    if route.phase == .changing { return String(decoding: try! JSONEncoder().encode(route), as: UTF8.self) }
    return "{\"destination\":\"\(route.destination)\",\"gateway\":\"192.0.2.1\",\"gatewayKind\":\"address\",\"gatewayScope\":0,"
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
// MARK: Re-pointing a shared protection in place

/// A value captured inside a route-double hook.
private final class Captured<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value?
    func set(_ value: Value) { lock.withLock { stored = value } }
    var value: Value? { lock.withLock { stored } }
}

private let resolver = "203.0.113.53"
/// The resolver's protection after the physical default moved to
/// 192.0.2.254 on interface 5: same gateway kind, new next hop and interface.
private let repointedResolver = RouteRequest(prefix: prefix(resolver + "/32"), gateway: .address(address("192.0.2.254")), interfaceIndex: 5,
                                             scoped: false)

private func record(for request: RouteRequest, phase: Route.Phase) -> Route {
    guard case .address(let gateway, let scope) = request.gateway else { fatalError("address next hops only") }
    return Route(destination: request.prefix.rawValue, gatewayKind: .address, gateway: gateway.rawValue, gatewayIndex: nil,
                 gatewayScope: scope, interfaceIndex: request.interfaceIndex, scoped: false, phase: phase)
}

private func writes(_ routes: RouteTableDouble, from start: Int) -> [RouteTableDouble.Operation] {
    routes.operations.dropFirst(start).filter {
        switch $0 {
        case .add, .change, .delete: true
        case .get, .routes: false
        }
    }
}

/// The physical default moves: to 192.0.2.254 on interface 5, or to an
/// on-link route on interface 4 (a gateway kind change).
private func roam(_ rig: ReleaseRig, onLink: Bool = false) throws {
    try rig.routes.delete(defaultRoute)
    try rig.routes.add(onLink
        ? RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .link(index: 4), interfaceIndex: 4, scoped: false)
        : RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.254")), interfaceIndex: 5, scoped: false))
}

@Suite("Network section: re-pointing a shared protection")
struct NetworkRepointTests {
    /// A holds the resolver's protection; the default then moves, so B's
    /// connect finds it needing a re-point. C is a third registered lease.
    private func roamedBeforeB(onLink: Bool = false) throws -> (ReleaseRig, F.Lease, F.Lease, F.Lease, Route) {
        let rig = try ReleaseRig(resolvers: [resolver], repointsEnabled: true)
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB), c = try rig.lease(3, profileC)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        let current = try #require(rig.journaled(a).first)
        #expect(rig.journaled(a) == [record(for: hostProtection(resolver), phase: .applied)])
        try roam(rig, onLink: onLink)
        return (rig, a, b, c, current)
    }

    @Test("a connect re-points the holder's record in place: changing (both identities) before RTM_CHANGE, a matching readback, then applied")
    func connectRepoints() throws {
        let (rig, a, b, _, current) = try roamedBeforeB()
        let target = record(for: repointedResolver, phase: .applied)
        let ledger = rig.fixture.coordinator, attemptA = rig.attemptID(a)
        let during = Captured<[Route]>()
        rig.routes.onChange = { _ in during.set(ledger.protectionRoutes(leaseID: a.id, attemptID: attemptA)) }
        let mark = rig.routes.operations.count
        let report = try rig.connect(b, .init(v4: ["203.0.113.0/25"]))
        #expect(report.plan.crossLease?.repoints == [.init(current: current, target: target.settled(.intent), holder: a.id, references: [a.id, b.id])])
        #expect(report.plan.protections.isEmpty)
        // Journaled before the change, with the previous identity.
        #expect(during.value == [target.changing(from: current)])
        #expect(during.value?.first?.previous == current)
        #expect(rig.journaled(a) == [target])
        // One kernel change and no delete-add window; B's tunnel route only after it.
        #expect(writes(rig.routes, from: mark) == [.change(repointedResolver), .add(link("203.0.113.0/25", b))])
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: repointedResolver)))
        #expect(!rig.routes.rows.contains(RouteTableDouble.row(for: hostProtection(resolver))))
        #expect(rig.network.snapshot.view.protections == [.init(holder: a.id, record: target, references: [a.id, b.id])])
        #expect(rig.fixture.coordinator.currentHealth().mode == .active)
    }

    /// The failed re-point's common outcome: `changing` stays journaled
    /// under A, A is pending, B's tunnel route was never added, and a later
    /// transaction (C's connect) is refused before any write.
    private func expectStuck(_ rig: ReleaseRig, _ a: F.Lease, _ b: F.Lease, _ c: F.Lease, current: Route, mark: Int,
                             sourceLocation: SourceLocation = #_sourceLocation) {
        let changing = record(for: repointedResolver, phase: .intent).changing(from: current)
        #expect(rig.journaled(a) == [changing], sourceLocation: sourceLocation)
        #expect(!writes(rig.routes, from: mark).contains(.add(link("203.0.113.0/25", b))), sourceLocation: sourceLocation)
        #expect(rig.fixture.coordinator.currentHealth().mode == .quiescing, sourceLocation: sourceLocation)
        // The table still names the last verified identity; the journal disagrees, so no plan proceeds.
        #expect(rig.network.snapshot.view.protections.map(\.record) == [current], sourceLocation: sourceLocation)
        let later = rig.routes.operations.count
        #expect(throws: RouteSliceApplier.Failure.refused(.invalidInput), sourceLocation: sourceLocation) {
            try rig.connect(c, .init(v4: ["198.51.100.0/24"]))
        }
        #expect(writes(rig.routes, from: later).isEmpty, sourceLocation: sourceLocation)
    }

    @Test("a refused RTM_CHANGE keeps changing journaled, marks the holder pending and writes nothing more")
    func changeRefused() throws {
        let (rig, a, b, c, current) = try roamedBeforeB()
        rig.routes.failures[.change(repointedResolver)] = .unavailable(errno: EPERM)
        let mark = rig.routes.operations.count
        #expect(throws: RouteSliceApplier.Failure.routeWrite(.unavailable(errno: EPERM))) { try rig.connect(b, .init(v4: ["203.0.113.0/25"])) }
        #expect(writes(rig.routes, from: mark) == [.change(repointedResolver)])
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: hostProtection(resolver))))
        expectStuck(rig, a, b, c, current: current, mark: mark)
    }

    @Test("a readback that does not show exactly the target keeps changing journaled, marks the holder pending and writes nothing more")
    func readbackAmbiguous() throws {
        let (rig, a, b, c, current) = try roamedBeforeB()
        let routes = rig.routes
        let other = RouteRequest(prefix: repointedResolver.prefix, gateway: .address(address("192.0.2.77")), interfaceIndex: 5, scoped: false)
        // The change succeeds, but the row is replaced before the readback.
        let armed = Flag()
        routes.onChange = { _ in armed.set(true) }
        routes.onRoutes = {
            guard armed.take() else { return }
            try? routes.delete(repointedResolver)
            try? routes.add(other)
        }
        let mark = rig.routes.operations.count
        #expect(throws: RouteSliceApplier.Failure.changed) { try rig.connect(b, .init(v4: ["203.0.113.0/25"])) }
        // The change, then only the injected replacement.
        #expect(writes(rig.routes, from: mark) == [.change(repointedResolver), .delete(repointedResolver), .add(other)])
        expectStuck(rig, a, b, c, current: current, mark: mark)
    }

    @Test("a re-point verified before a later failure stands: the table names the target and the next connect shares it")
    func verifiedRepointKeptOnLaterFailure() throws {
        let (rig, a, b, c, _) = try roamedBeforeB()
        rig.routes.failures[.add(link("203.0.113.0/25", b))] = .unavailable(errno: EPERM)
        #expect(throws: RouteSliceApplier.Failure.routeWrite(.unavailable(errno: EPERM))) { try rig.connect(b, .init(v4: ["203.0.113.0/25"])) }
        let target = record(for: repointedResolver, phase: .applied)
        #expect(rig.journaled(a) == [target])
        #expect(rig.network.snapshot.view.protections == [.init(holder: a.id, record: target, references: [a.id])])
        #expect(rig.fixture.coordinator.currentHealth().mode == .active)
        let report = try rig.connect(c, .init(v4: ["203.0.113.0/26"]))
        #expect(report.plan.crossLease?.sharedProtections.map(\.record) == [target] && report.plan.crossLease?.repoints.isEmpty == true)
    }

    @Test("a lease re-pointing its own admission record keeps the target when it then journals a new protection")
    func ownRecordRepointedThenExtended() throws {
        let rig = try ReleaseRig(resolvers: [resolver], repointsEnabled: true)
        let b = try rig.lease(2, profileB, gateway: "203.0.113.20")
        let attemptB = rig.attemptID(b)
        // B was admitted with its gateway protected, as admission does.
        let admitted = record(for: hostProtection("203.0.113.20"), phase: .applied)
        #expect(rig.fixture.coordinator.updateProtectionRoutes(leaseID: b.id, attemptID: attemptB, routes: [admitted]))
        try rig.routes.add(hostProtection("203.0.113.20"))
        _ = rig.network.withSection { table in
            table.admit(.init(leaseID: b.id, attemptID: attemptB, tunnelIndex: b.tunnel, gateway: b.gateway))
            table.view.protections.append(.init(holder: b.id, record: admitted, references: [b.id]))
        }
        try roam(rig)
        let report = try rig.connect(b, .init(v4: ["203.0.113.0/24"]))
        let gatewayTarget = RouteRequest(prefix: prefix("203.0.113.20/32"), gateway: .address(address("192.0.2.254")), interfaceIndex: 5,
                                         scoped: false)
        #expect(report.plan.crossLease?.repoints.map(\.holder) == [b.id])
        #expect(rig.journaled(b) == [record(for: gatewayTarget, phase: .applied), record(for: repointedResolver, phase: .applied)])
    }

    @Test("a gateway kind change is refused before any write: no RTM_CHANGE, the record and admission untouched")
    func kindChangeRefused() throws {
        let (rig, a, b, _, current) = try roamedBeforeB(onLink: true)
        let mark = rig.routes.operations.count
        #expect(throws: RouteSliceApplier.Failure.refused(.invalidInput)) { try rig.connect(b, .init(v4: ["203.0.113.0/25"])) }
        #expect(writes(rig.routes, from: mark).isEmpty)
        #expect(rig.journaled(a) == [current])
        #expect(rig.fixture.coordinator.currentHealth().mode == .active)
    }

    @Test("a re-point left changing is resolved by the holder's release only once every other journaled engine is quiesced: either identity is deleted",
          arguments: [false, true])
    func changingReleasedBehindBarrier(changeTookEffect: Bool) throws {
        let (rig, a, b, c, _) = try roamedBeforeB()
        let routes = rig.routes, fileSystem = rig.fixture.sandbox.fileSystem
        if changeTookEffect {
            // The kernel change lands; the `applied` write that follows does not commit.
            routes.onChange = { _ in fileSystem.inject(.rename, times: 1) }
        } else {
            routes.failures[.change(repointedResolver)] = .unavailable(errno: EPERM)
        }
        #expect(throws: (any Error).self) { try rig.connect(b, .init(v4: ["203.0.113.0/25"])) }
        routes.onChange = nil
        let standing = changeTookEffect ? repointedResolver : hostProtection(resolver)
        #expect(routes.rows.contains(RouteTableDouble.row(for: standing)))
        #expect(rig.journaled(a).map(\.phase) == [.changing])
        // B and C are journaled and not proven quiesced: nothing is deleted.
        let mark = routes.operations.count
        #expect(try rig.release(a) == .init(clean: false, takeovers: []))
        #expect(deletes(routes, from: mark) == [link("203.0.113.0/24", a)])
        #expect(rig.journaled(a).map(\.phase) == [.changing])
        rig.quiesced = [rig.pending(b)]
        #expect(rig.release(a, attempt: rig.attemptID(a)) == .init(clean: false, takeovers: []))
        #expect(deletes(routes, from: mark).count == 1)
        // With every other journaled engine proven quiesced, the identity that stands goes.
        rig.quiesced = [rig.pending(b), rig.pending(c)]
        #expect(rig.release(a, attempt: rig.attemptID(a)) == .init(clean: true, takeovers: []))
        #expect(deletes(routes, from: mark).dropFirst() == [standing])
        #expect(rig.journaled(a).isEmpty && !routes.rows.contains { $0.prefix == standing.prefix })
    }

    @Test("a release transfers the shared record, then re-points it under the new holder; the takeover shares the target unplanned again")
    func releaseRepoints() throws {
        let rig = try ReleaseRig(resolvers: [resolver], repointsEnabled: true)
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["203.0.113.0/25"]))
        let current = try #require(rig.journaled(a).first)
        try roam(rig)
        let target = record(for: repointedResolver, phase: .applied)
        let ledger = rig.fixture.coordinator, attemptB = rig.attemptID(b)
        let during = Captured<[Route]>()
        rig.routes.onChange = { _ in during.set(ledger.protectionRoutes(leaseID: b.id, attemptID: attemptB)) }
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: true, takeovers: [.unchanged(b.id)]))
        #expect(during.value == [target.changing(from: current)])
        #expect(writes(rig.routes, from: mark) == [.delete(link("203.0.113.0/24", a)), .change(repointedResolver)])
        #expect(rig.journaled(a).isEmpty && rig.journaled(b) == [target])
        #expect(rig.network.snapshot.view.protections == [.init(holder: b.id, record: target, references: [b.id])])
    }

    @Test("a failed re-point in a release stops it before installs and takeovers, with changing kept under the pending holder")
    func releaseRepointFails() throws {
        let rig = try ReleaseRig(resolvers: [resolver], repointsEnabled: true)
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["203.0.113.0/25"]))
        let current = try #require(rig.journaled(a).first)
        try roam(rig)
        rig.routes.failures[.change(repointedResolver)] = .unavailable(errno: EPERM)
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: false, takeovers: [], pending: [rig.pending(b)]))
        #expect(writes(rig.routes, from: mark) == [.delete(link("203.0.113.0/24", a)), .change(repointedResolver)])
        #expect(rig.journaled(b) == [record(for: repointedResolver, phase: .intent).changing(from: current)])
        try rig.expectBlockedAfterClearing(a)
    }

    @Test("no re-point runs while the release leaves a record pending: every record keeps its next hop")
    func pendingDefersRepoint() throws {
        let rig = try ReleaseRig(resolvers: [resolver, "198.51.100.53"], repointsEnabled: true)
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["198.51.100.0/24", "203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["198.51.100.0/25"]))
        // A row on B's tunnel that no lease owns still covers the first resolver.
        try rig.routes.add(link("203.0.113.0/25", b))
        let records = rig.journaled(a)
        try roam(rig)
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: false, takeovers: [.deferred(b.id)]))
        #expect(!writes(rig.routes, from: mark).contains { if case .change = $0 { true } else { false } })
        func sorted(_ routes: [Route]) -> [Route] { routes.sorted { $0.destination < $1.destination } }
        #expect(records.count == 2 && sorted(rig.journaled(a) + rig.journaled(b)) == sorted(records))
    }

    @Test("a release never re-points across a gateway kind change: the record is left as it is and the takeover needing it is refused")
    func releaseKindChangeLeft() throws {
        let rig = try ReleaseRig(resolvers: [resolver], repointsEnabled: true)
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["203.0.113.0/25"]))
        let current = try #require(rig.journaled(a).first)
        try roam(rig, onLink: true)
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: true, takeovers: [.refused(b.id)], pending: [rig.pending(b)]))
        #expect(writes(rig.routes, from: mark) == [.delete(link("203.0.113.0/24", a))])
        #expect(rig.journaled(b) == [current])
    }

    @Test("with re-pointing off, a release issues no change: the stale record stays with its holder pending and the takeover needing it is refused")
    func releaseDisabledLeavesStale() throws {
        let rig = try ReleaseRig(resolvers: [resolver])
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        try rig.connect(b, .init(v4: ["203.0.113.0/25"]))
        let current = try #require(rig.journaled(a).first)
        try roam(rig)
        let mark = rig.routes.operations.count
        #expect(try rig.release(a) == .init(clean: true, takeovers: [.refused(b.id)], pending: [rig.pending(b)]))
        #expect(writes(rig.routes, from: mark) == [.delete(link("203.0.113.0/24", a))])
        #expect(rig.journaled(b) == [current])
        try rig.expectBlockedAfterClearing(a)
    }

    @Test("an IPv6 shared record needing a re-point is refused as with re-pointing off, even when re-pointing is on")
    func connectIPv6Refused() throws {
        let v6Resolver = "2001:db8:5::53"
        let rig = try ReleaseRig(resolvers: [v6Resolver], repointsEnabled: true)
        let v6Default = RouteRequest(prefix: prefix("::/0"), gateway: .address(address("2001:db8:fffe::1")), interfaceIndex: 4, scoped: false)
        try rig.routes.add(v6Default)
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v6: ["2001:db8:5::/64"]))
        let current = try #require(rig.journaled(a).first)
        #expect(current.destination == v6Resolver + "/128")
        try rig.routes.delete(v6Default)
        try rig.routes.add(RouteRequest(prefix: prefix("::/0"), gateway: .address(address("2001:db8:fffe::2")), interfaceIndex: 5, scoped: false))
        let mark = rig.routes.operations.count
        #expect(throws: RouteSliceApplier.Failure.refused(.invalidInput)) { try rig.connect(b, .init(v6: ["2001:db8:5::/80"])) }
        #expect(writes(rig.routes, from: mark).isEmpty && rig.journaled(a) == [current])
    }

    @Test("with re-pointing off, a connect whose shared record an installed route needs is refused with no change issued")
    func connectDisabledRefused() throws {
        let rig = try ReleaseRig(resolvers: [resolver])
        let a = try rig.lease(1, profileA), b = try rig.lease(2, profileB)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        let current = try #require(rig.journaled(a).first)
        try roam(rig)
        let mark = rig.routes.operations.count
        #expect(throws: RouteSliceApplier.Failure.refused(.invalidInput)) { try rig.connect(b, .init(v4: ["203.0.113.0/25"])) }
        #expect(writes(rig.routes, from: mark).isEmpty && rig.journaled(a) == [current])
        #expect(rig.fixture.coordinator.currentHealth().mode == .active)
    }

    @Test("a re-point that cannot run, needed only by the new lease's own prefixes, skips them as unprotectable and the connect goes on",
          arguments: ["disabled", "kindChange"])
    func unavailableRepointSkipsNewPrefixes(cause: String) throws {
        let rig = try ReleaseRig(repointsEnabled: cause == "kindChange")
        let b = try rig.lease(2, profileB, gateway: "203.0.113.20")
        let attemptB = rig.attemptID(b)
        // B holds its gateway's protection; no installed route covers the gateway.
        let admitted = record(for: hostProtection("203.0.113.20"), phase: .applied)
        #expect(rig.fixture.coordinator.updateProtectionRoutes(leaseID: b.id, attemptID: attemptB, routes: [admitted]))
        try rig.routes.add(hostProtection("203.0.113.20"))
        _ = rig.network.withSection { table in
            table.admit(.init(leaseID: b.id, attemptID: attemptB, tunnelIndex: b.tunnel, gateway: b.gateway))
            table.view.protections.append(.init(holder: b.id, record: admitted, references: [b.id]))
        }
        try roam(rig, onLink: cause == "kindChange")
        let mark = rig.routes.operations.count
        let report = try rig.connect(b, .init(v4: ["203.0.113.0/24", "198.51.100.0/24"]))
        #expect(report.plan.skipped.contains(.init(prefix: prefix("203.0.113.0/24"), reason: .unprotectable)))
        #expect(report.installed == [link("198.51.100.0/24", b)] && report.plan.crossLease?.repoints.isEmpty == true)
        #expect(writes(rig.routes, from: mark) == [.add(link("198.51.100.0/24", b))])
        #expect(rig.journaled(b) == [admitted])
    }
}

@Suite("Network section: the re-point step's own guards")
struct RepointStepTests {
    /// A holds the resolver's protection and the default has moved: the
    /// re-point B's connect would plan, called directly.
    private func roamed() throws -> (ReleaseRig, F.Lease, NetworkOwnership.Attempt, RouteSlicePlan.CrossLeasePlan.Repoint) {
        let rig = try ReleaseRig(resolvers: [resolver], repointsEnabled: true)
        let a = try rig.lease(1, profileA)
        try rig.connect(a, .init(v4: ["203.0.113.0/24"]))
        let current = try #require(rig.journaled(a).first)
        try roam(rig)
        let repoint = RouteSlicePlan.CrossLeasePlan.Repoint(current: current, target: record(for: repointedResolver, phase: .intent),
                                                           holder: a.id, references: [a.id])
        return (rig, a, rig.pending(a), repoint)
    }

    private func run(_ rig: ReleaseRig, _ holder: NetworkOwnership.Attempt, _ repoint: RouteSlicePlan.CrossLeasePlan.Repoint,
                     proceed: @escaping () -> Bool = { true }) -> NetworkOwnership.RepointFailure? {
        NetworkOwnership.repoint(repoint, holder: holder, ledger: rig.fixture.coordinator, routes: rig.routes, proceed: proceed)
    }

    @Test("refused with nothing written: a kind change, a record the holder no longer journals, a row that no longer matches")
    func refusedBeforeAnyWrite() throws {
        let (rig, a, holder, repoint) = try roamed()
        let before = rig.journaled(a)
        let mark = rig.routes.operations.count
        let onLink = Route(destination: repoint.target.destination, gatewayKind: .link, gateway: nil, gatewayIndex: 5, gatewayScope: 0,
                           interfaceIndex: 5, scoped: false, phase: .intent)
        #expect(run(rig, holder, .init(current: repoint.current, target: onLink, holder: a.id, references: [a.id])) == .kindChange)
        // Same kind but outside the verified scope (on-link, IPv6, scoped): never re-pointed.
        let onLinkHeld = Route(destination: repoint.current.destination, gatewayKind: .link, gateway: nil, gatewayIndex: 4, gatewayScope: 0,
                               interfaceIndex: 4, scoped: false, phase: .applied)
        #expect(run(rig, holder, .init(current: onLinkHeld, target: onLink, holder: a.id, references: [a.id])) == .outsideVerifiedScope)
        let v6Held = Route(destination: "2001:db8:5::53/128", gatewayKind: .address, gateway: "2001:db8:fffe::1", gatewayIndex: nil,
                           gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .applied)
        var v6Target = v6Held
        v6Target.gateway = "2001:db8:fffe::2"; v6Target.interfaceIndex = 5; v6Target.phase = .intent
        #expect(run(rig, holder, .init(current: v6Held, target: v6Target, holder: a.id, references: [a.id])) == .outsideVerifiedScope)
        var scopedHeld = repoint.current, scopedTarget = repoint.target
        scopedHeld.scoped = true; scopedTarget.scoped = true; scopedTarget.interfaceIndex = scopedHeld.interfaceIndex
        #expect(run(rig, holder, .init(current: scopedHeld, target: scopedTarget, holder: a.id, references: [a.id])) == .outsideVerifiedScope)
        var stale = repoint.current
        stale.gateway = "192.0.2.9"
        #expect(run(rig, holder, .init(current: stale, target: repoint.target, holder: a.id, references: [a.id])) == .notHeld)
        // Another attempt's view of the same lease holds nothing.
        #expect(run(rig, .init(leaseID: a.id, attemptID: attempt(9)), repoint) == .notHeld)
        try rig.routes.delete(hostProtection(resolver))
        try rig.routes.add(RouteRequest(prefix: repointedResolver.prefix, gateway: .address(address("192.0.2.77")), interfaceIndex: 4, scoped: false))
        let afterSetup = rig.routes.operations.count
        #expect(run(rig, holder, repoint) == .notMatching)
        #expect(rig.journaled(a) == before)
        #expect(writes(rig.routes, from: afterSetup).isEmpty && writes(rig.routes, from: mark).count == 2)
    }

    @Test("only an unscoped IPv4 address-to-address re-point, on the same or another interface, is executable")
    func executableScope() throws {
        let (_, a, _, repoint) = try roamed()
        #expect(repoint.executable && repoint.inVerifiedScope)
        var sameInterface = repoint.target
        sameInterface.interfaceIndex = repoint.current.interfaceIndex; sameInterface.gateway = "192.0.2.2"
        #expect(RouteSlicePlan.CrossLeasePlan.Repoint(current: repoint.current, target: sameInterface, holder: a.id, references: [a.id]).executable)
        let onLink = Route(destination: repoint.current.destination, gatewayKind: .link, gateway: nil, gatewayIndex: 5, gatewayScope: 0,
                           interfaceIndex: 5, scoped: false, phase: .intent)
        var onLinkHeld = onLink
        onLinkHeld.gatewayIndex = 4; onLinkHeld.interfaceIndex = 4; onLinkHeld.phase = .applied
        let kind = RouteSlicePlan.CrossLeasePlan.Repoint(current: repoint.current, target: onLink, holder: a.id, references: [a.id])
        let linkToLink = RouteSlicePlan.CrossLeasePlan.Repoint(current: onLinkHeld, target: onLink, holder: a.id, references: [a.id])
        #expect(kind.changesKind && !kind.executable)
        #expect(!linkToLink.changesKind && !linkToLink.inVerifiedScope && !linkToLink.executable)
        let v6Held = Route(destination: "2001:db8:5::53/128", gatewayKind: .address, gateway: "2001:db8:fffe::1", gatewayIndex: nil,
                           gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .applied)
        var v6Target = v6Held
        v6Target.gateway = "2001:db8:fffe::2"; v6Target.phase = .intent
        let v6 = RouteSlicePlan.CrossLeasePlan.Repoint(current: v6Held, target: v6Target, holder: a.id, references: [a.id])
        #expect(!v6.changesKind && !v6.executable)
    }

    @Test("a row replaced or removed while changing is journaled gets no change: the record stays changing", arguments: [false, true])
    func replacedDuringJournalWrite(removed: Bool) throws {
        let (rig, a, holder, repoint) = try roamed()
        let routes = rig.routes, fileSystem = rig.fixture.sandbox.fileSystem
        let foreign = RouteRequest(prefix: repointedResolver.prefix, gateway: .address(address("192.0.2.77")), interfaceIndex: 4, scoped: false)
        let armed = Flag()
        armed.set(true)
        // Once the `changing` write commits, before the step reads again.
        fileSystem.onRenamed = {
            guard armed.take() else { return }
            try? routes.delete(hostProtection(resolver))
            if !removed { try? routes.add(foreign) }
        }
        let mark = routes.operations.count
        #expect(run(rig, holder, repoint) == .replacedBeforeChange)
        fileSystem.onRenamed = nil
        #expect(!routes.operations.dropFirst(mark).contains { if case .change = $0 { true } else { false } })
        #expect(rig.journaled(a) == [repoint.target.changing(from: repoint.current)])
    }

    @Test("a stop after changing is journaled leaves it journaled with no kernel change; an uncommitted changing write changes nothing")
    func stopsAndJournalFailures() throws {
        let (rig, a, holder, repoint) = try roamed()
        let before = rig.journaled(a)
        let mark = rig.routes.operations.count
        rig.fixture.sandbox.fileSystem.inject(.rename, times: 1)
        #expect(run(rig, holder, repoint) == .journalWrite)
        #expect(rig.journaled(a) == before && writes(rig.routes, from: mark).isEmpty)
        // The first check passes, the second (before RTM_CHANGE) does not.
        var checks = 0
        #expect(run(rig, holder, repoint, proceed: { checks += 1; return checks < 2 }) == .stopped)
        #expect(rig.journaled(a) == [repoint.target.changing(from: repoint.current)] && writes(rig.routes, from: mark).isEmpty)
    }
}

// MARK: Startup recovery of a re-point that did not finish

/// A `changing` record re-pointing `record(destination)` (via 192.0.2.1 on
/// interface 4) to 192.0.2.254 on interface 5.
private func changingRecord(_ destination: String) -> (record: Route, previous: RouteRequest, target: RouteRequest) {
    let target = RouteRequest(prefix: prefix(destination), gateway: .address(address("192.0.2.254")), interfaceIndex: 5, scoped: false)
    let current = record(destination)
    return (record(for: target, phase: .intent).changing(from: current), current.request!, target)
}

@Suite("Network section: startup recovery of a changing record")
struct ChangingRecoveryTests {
    enum Standing: String, CaseIterable { case nothing, previous, target, conflicting }

    @Test("with every interface gone: an empty key is pruned, either identity is deleted, anything else is held", arguments: Standing.allCases)
    func everyInterfaceGone(standing: Standing) throws {
        let harness = EngineHarness()
        let (changing, previous, target) = changingRecord("203.0.113.9/32")
        let conflicting = RouteRequest(prefix: previous.prefix, gateway: .address(address("192.0.2.77")), interfaceIndex: 4, scoped: false)
        let written: RouteRequest? = switch standing {
        case .nothing: nil
        case .previous: previous
        case .target: target
        case .conflicting: conflicting
        }
        if let written { try harness.routes.add(written) }
        let (sandbox, coordinator) = try startHelper(journal([(1, profileA, [changing])]), harness, leases: [1])
        switch standing {
        case .nothing, .previous, .target:
            #expect(deletes(harness.routes) == [written].compactMap { $0 })
            #expect(harness.routes.rows.isEmpty)
            #expect(try engine(sandbox, 1) == nil)
            #expect(coordinator.currentHealth().mode == .active)
        case .conflicting:
            #expect(deletes(harness.routes).isEmpty && harness.routes.rows == [RouteTableDouble.row(for: conflicting)])
            #expect(try engine(sandbox, 1)?.network?.protectionRoutes == [changing])
            #expect(coordinator.currentHealth().mode == .quiescing)
        }
    }

    @Test("while another journaled interface survives, a changing record is kept whichever identity stands", arguments: [false, true])
    func survivingInterfaceKeeps(targetWritten: Bool) throws {
        let harness = EngineHarness()
        harness.presence.answer { name in name == "utun257" ? .present : .absent }
        let (changing, previous, target) = changingRecord("203.0.113.9/32")
        try harness.routes.add(targetWritten ? target : previous)
        let (sandbox, coordinator) = try startHelper(journal([(1, profileA, [changing]), (2, profileB, [])]), harness, leases: [1, 2])
        #expect(deletes(harness.routes).isEmpty && harness.routes.rows.count == 1)
        #expect(try engine(sandbox, 1)?.network?.protectionRoutes == [changing])
        #expect(coordinator.currentHealth().mode == .quiescing)
    }
}
