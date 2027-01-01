import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import TestFolders
import Testing
import VPNCore
@testable import ZeoVPNHelperCore
import FixtureDNSRecord

// Route slice S4b: applying a route-slice engine's plan before it is reported
// up. Doubles only: the physical interface is index 4, every fake tunnel 9.

private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private let defaultRoute = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let protection = RouteRequest(prefix: prefix("203.0.113.1/32"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let gatewayNet = RouteRequest(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
private let otherNet = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
private let serverHost = RouteRequest(prefix: prefix("198.51.100.53/32"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)

private func routedMetadata(includes: [String] = ["203.0.113.0/24", "198.51.100.0/25"], dns: [String] = ["198.51.100.53"],
                            overflow: EngineNetworkOverflow = [], split: [String] = [], defaultDomain: String? = nil, excludes: [String] = [],
                            offer: AllTrafficOffer = .unclear) throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
        dnsServers: dns.map(address), defaultDomain: defaultDomain.map { DNSDomain(rawValue: $0)! }, splitDNSDomains: split.map { DNSDomain(rawValue: $0)! },
        ipv4SplitInclude: includes.map(prefix), ipv4SplitExclude: excludes.map(prefix), ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: fixtureGateway, overflow: overflow, allTrafficIPv4: offer)
}

private func sliceStatus(_ fixture: EngineFixture, _ lease: CreatedLease, profile: ProfileID = profileA, attempt n: Int = 1) -> EngineStatusResult? {
    sliceStatus(fixture.supervisor, lease, profile: profile, attempt: n)
}

/// For work that a fixture's own doubles keep: it may hold the supervisor only
/// weakly, or neither would ever go.
private func sliceStatus(_ supervisor: EngineSupervisor, _ lease: CreatedLease, profile: ProfileID = profileA, attempt n: Int = 1) -> EngineStatusResult? {
    let answer = lease.capabilityBytes.withUnsafeBytes {
        supervisor.status(profileID: profile, leaseID: lease.leaseID, attemptID: attempt(n), capability: $0, routeSliceSession: true)
    }
    guard case .success(let status) = answer else { return nil }
    return status
}

/// Starts a route-slice engine and brings its runner up with `metadata`.
private func startSlice(_ fixture: EngineFixture, metadata: EngineNetworkMetadata, leftOut: [String] = [],
                        added: [String] = [], names: [String] = [], servers: [String] = [],
                        usesNames: Bool = true, usesRoutes: Bool = true) async throws -> (CreatedLease, FakeRunner) {
    let lease = try fixture.lease(profileA, 1)
    guard case .success = fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1), leftOut: leftOut, added: added,
                                                                    names: names, servers: servers, usesNames: usesNames, usesRoutes: usesRoutes),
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

/// As `startSlice`, for an OpenVPN profile. An attempt after the first ends the
/// one before it.
private func startOpenVPNSlice(_ fixture: EngineFixture, _ lease: CreatedLease, metadata: EngineNetworkMetadata, attempt n: Int = 1, launch: Int = 0,
                               host: String = "vpn.example.com", port: Int = 1_194, rules: String = "0a", isListed: Bool = true,
                               added: [String] = [], usesNames: Bool = true, usesRoutes: Bool = true) async throws -> FakeRunner {
    if n > 1 {
        _ = lease.capabilityBytes.withUnsafeBytes {
            fixture.supervisor.stop(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(n - 1), capability: $0)
        }
        #expect(await eventually { sliceStatus(fixture, lease, attempt: n - 1)?.engineState == .exited })
        // As the kernel does when the interface goes; the next one has the same index here.
        fixture.harness.routes.purge(interfaceIndex: otherNet.interfaceIndex)
    }
    let digest = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: rules, count: 32)))
    let gateways = isListed ? ProfileGateways(endpoints: try ["vpn.example.com", "backup.example.com"].map { try VPNEndpoint(host: $0, port: port) }, checks: [.openVPNTrust(digest)]) : nil
    let request = try EngineStartOpenVPNRequest(
        profileID: profileA, leaseID: lease.leaseID, capability: LeaseCapability(copying: lease.capabilityBytes), attemptID: attempt(n),
        server: VPNEndpoint(host: host, port: port), transport: .udp, gatewayAddress: fixtureGateway, trustDigest: digest,
        excludedRoutes: [], includedRoutes: added.map(prefix), gateways: gateways, usesGatewayNames: usesNames, usesGatewayRoutes: usesRoutes)
    var ends: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
    defer { close(ends[0]) }
    let channel = try #require(RunnerChannelEnd(taking: FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)))
    guard case .success = fixture.supervisor.startOpenVPN(request, channel: channel, connection: fixture.connection,
                                                              before: .now + .seconds(60)) else { throw LeaseTestError.unexpectedBody }
    let runner = try #require(await fixture.launchedRunner(launch))
    #expect(await eventually { runner.receivedOpenVPNStart != nil })
    runner.push(.tlsConnected)
    runner.push(.up(metadata))
    _ = await eventually { [.up, .exited].contains(sliceStatus(fixture, lease, attempt: n)?.engineState) }
    return runner
}

private func routedFixture() throws -> EngineFixture {
    let fixture = try EngineFixture()
    try fixture.harness.routes.add(defaultRoute)
    return fixture
}

private func reconnect(_ fixture: EngineFixture, _ lease: CreatedLease, attempt n: Int = 1,
                       capability: [UInt8]? = nil) -> EngineServiceAnswer<EngineReconnectResult> {
    (capability ?? lease.capabilityBytes).withUnsafeBytes {
        fixture.supervisor.reconnect(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(n), capability: $0)
    }
}

private func outcome(_ answer: EngineServiceAnswer<EngineReconnectResult>) -> EngineReconnectResult? {
    if case .success(let result) = answer { result } else { nil }
}

@Suite("Route slice: the count of diagnostic lines")
struct RouteSliceDiagnosticsCountTests {
    @Test("the count goes on where the window stops, stays after the exit, and is there whenever a status is")
    func counted() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(configure: { $0.now = { clock.now } })
        try fixture.harness.routes.add(defaultRoute)
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        let before = try #require(sliceStatus(fixture, lease))
        #expect(before.network != nil)
        let start = try #require(before.diagnosticsAppended)
        for line in 1...20 {
            clock.advance(by: .seconds(1))
            // The same text each time: only the count tells the lines apart.
            runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "again")!))
            #expect(await eventually { sliceStatus(fixture, lease)?.diagnosticsAppended == start + UInt64(line) })
        }
        #expect(sliceStatus(fixture, lease)?.diagnostics.count == 16)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        let after = try #require(sliceStatus(fixture, lease))
        #expect(try #require(after.diagnosticsAppended) >= start + 20)
    }
}

@Suite("Route slice: a new connection for a frozen tunnel")
struct RouteSliceReconnectRequestTests {
    @Test("an engine that is up is told once; again only after a while, and only with its own attempt and capability")
    func toldOnce() async throws {
        let fixture = try routedFixture()
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(outcome(reconnect(fixture, lease, attempt: 2)) == nil)
        #expect(outcome(reconnect(fixture, lease, capability: [UInt8](repeating: 0xEE, count: 32))) == nil)
        #expect(outcome(reconnect(fixture, lease)) == .requested)
        #expect(await eventually { runner.sentCommands == ["tunnelStart", "reconnect"] })
        #expect(outcome(reconnect(fixture, lease)) == .notNow)
        #expect(runner.sentCommands == ["tunnelStart", "reconnect"])
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
    }

    /// The times are written out: the PRD promises 150 seconds, so another
    /// value of the constant has to fail here.
    @Test("at most one in 150 seconds, from the last one that was sent; a refused request does not start the time again")
    func spacing() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(configure: { $0.now = { clock.now } })
        try fixture.harness.routes.add(defaultRoute)
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(outcome(reconnect(fixture, lease)) == .requested)
        try #require(await eventually { runner.sentReconnects.count == 1 })
        for sent in 2...3 {
            clock.advance(by: .seconds(100))
            #expect(outcome(reconnect(fixture, lease)) == .notNow)
            clock.advance(by: .milliseconds(49_999))
            #expect(outcome(reconnect(fixture, lease)) == .notNow)
            clock.advance(by: .milliseconds(1))
            #expect(outcome(reconnect(fixture, lease)) == .requested)
            try #require(await eventually { runner.sentReconnects.count == sent })
        }
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
    }

    @Test("an engine that reconnects, or has ended, is not told")
    func notWhileReconnecting() async throws {
        let fixture = try routedFixture()
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        runner.push(.reconnecting)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .reconnecting })
        #expect(outcome(reconnect(fixture, lease)) == .notNow)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(outcome(reconnect(fixture, lease)) == .notNow)
        #expect(!runner.sentCommands.contains("reconnect"))
    }

    @Test("only the runner's word counts a rescue: not the request, and not a repair by the engine")
    func counted() async throws {
        let fixture = try routedFixture()
        let metadata = try routedMetadata()
        let (lease, runner) = try await startSlice(fixture, metadata: metadata)
        func count() -> UInt16? { sliceStatus(fixture, lease)?.network?.requestedReconnects }
        #expect(outcome(reconnect(fixture, lease)) == .requested)
        #expect(await eventually { runner.sentCommands.contains("reconnect") })
        runner.push(.reconnecting)
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .reconnecting })
        #expect(count() == 0)
        runner.push(.metadata(metadata))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .up })
        #expect(count() == 0)
        let command = try #require(runner.sentReconnects.first)
        runner.push(.requestedReconnect(deadline: command))
        #expect(await eventually { count() == 1 })
        // One command, one rescue: a second one is a runner that is not trusted.
        runner.push(.requestedReconnect(deadline: command))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(sliceStatus(fixture, lease)?.exitReason == .engineCrashed)
    }

    @Test("a command that was dropped leaves nothing that a later word could use", arguments: [true, false])
    func dropped(repeats: Bool) async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(configure: { $0.now = { clock.now } })
        try fixture.harness.routes.add(defaultRoute)
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        func count() -> UInt16? { sliceStatus(fixture, lease)?.network?.requestedReconnects }
        #expect(outcome(reconnect(fixture, lease)) == .requested)
        #expect(await eventually { runner.sentReconnects.count == 1 })
        clock.advance(by: SupervisedEngine.reconnectSpacing)
        #expect(outcome(reconnect(fixture, lease)) == .requested)
        #expect(await eventually { runner.sentReconnects.count == 2 })
        let commands = runner.sentReconnects
        #expect(commands[0] < commands[1])
        // The first one was dropped; the second one is carried out.
        runner.push(.requestedReconnect(deadline: commands[1]))
        #expect(await eventually { count() == 1 })
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
        runner.push(.requestedReconnect(deadline: commands[repeats ? 1 : 0]))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(sliceStatus(fixture, lease)?.exitReason == .engineCrashed && count() == 1)
    }

    enum Meanwhile: CaseIterable { case nothing, repairing, repaired, stopping }

    @Test("a request that waited is sent only while the same connection still stands", arguments: Meanwhile.allCases)
    func waited(meanwhile: Meanwhile) async throws {
        let scheduler = HoldingScheduler()
        let fixture = try EngineFixture(configure: { $0.scheduler = scheduler })
        try fixture.harness.routes.add(defaultRoute)
        let metadata = try routedMetadata()
        let (lease, runner) = try await startSlice(fixture, metadata: metadata)
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
        scheduler.hold()
        #expect(outcome(reconnect(fixture, lease)) == .requested)
        #expect(scheduler.heldCount == 1)
        switch meanwhile {
        case .nothing: break
        case .repairing, .repaired:
            runner.push(.reconnecting)
            #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .reconnecting })
            if meanwhile == .repaired {
                runner.push(.metadata(metadata))
                #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .up })
            }
        case .stopping: _ = fixture.stop(lease, profileA, attempt(1))
        }
        scheduler.release()
        #expect(runner.sentCommands.contains("reconnect") == (meanwhile == .nothing))
    }

    @Test("an engine of the other kind is refused")
    func ordinaryEngine() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(failureCode(reconnect(fixture, lease)) == .conflict)
        #expect(!runner.sentCommands.contains("reconnect"))
    }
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

    @Test("a runner that exits without a terminal event is a visible crash that leaves no route, interface or engine record")
    func abandonedRunnerIsCleanedUp() async throws {
        let fixture = try routedFixture()
        let interfaces = fixture.harness.interfaces
        fixture.harness.presence.answer { _ in interfaces.openedInterfaces.allSatisfy(\.isClosed) ? .absent : .present }
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata())
        #expect(sliceStatus(fixture, lease)?.engineState == .up)
        #expect(fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
        // The runner's stall watchdog ends the process with this status.
        runner.end(.exited(70))
        #expect(await eventually { sliceStatus(fixture, lease)?.engineState == .exited })
        #expect(sliceStatus(fixture, lease)?.exitReason == .engineCrashed)
        #expect(await eventually { (try? fixture.journalEngine(lease)) == nil })
        #expect(!interfaces.openedInterfaces.isEmpty && interfaces.openedInterfaces.allSatisfy(\.isClosed))
        #expect(!fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
        #expect(fixture.coordinator.currentHealth().mode == .active)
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

    @Test("an unknown read or a stop during apply ends the attempt before it is up")
    func refusalsAndStop() async throws {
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
        // The injected clock moves past the deadline only at the checkpoint
        // after the protection add, so host load cannot expire it earlier.
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock, networkApplyTimeout: .seconds(10))
        try fixture.harness.routes.add(defaultRoute)
        fixture.harness.snapshot.onRead = { read in if read == 3 { clock.advance(by: .seconds(11)) } }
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
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock, networkApplyTimeout: .seconds(10))
        try fixture.harness.routes.add(defaultRoute)
        fixture.harness.routes.onAdd = { request in if request == gatewayNet { clock.advance(by: .seconds(11)) } }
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
        // M3 D5: pushed DNS with nothing eligible (no server, no domain, or
        // only refused domains) is not applied, with the helper's reasons.
        let special = try routedMetadata(split: ["local", "corp", "corp.test"])
        let skipped = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: special, retained: 0))
        #expect(skipped.dns == .publicationHeld && skipped.dnsPlan == nil)
        #expect(skipped.dnsSkippedDomains == [.init(domain: DNSDomain(rawValue: "local")!, reason: .specialPurpose),
                                              .init(domain: DNSDomain(rawValue: "corp")!, reason: .requiresVPNWideDNS)])
        let onlySkipped = try routedMetadata(split: ["local", "corp"])
        #expect(RouteSliceDNSPlan.domains(onlySkipped, added: []).isEmpty)
        for metadata in [try routedMetadata(dns: [], split: ["corp.test"]), try routedMetadata(), onlySkipped] {
            let report = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0))
            #expect(report.dns == .notApplied && report.dnsPlan == nil)
        }
        let allSkipped = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: onlySkipped, retained: 0))
        #expect(allSkipped.dnsSkippedDomains.map(\.reason) == [.specialPurpose, .requiresVPNWideDNS])
        // Nothing pushed at all: no DNS state.
        #expect(EngineSupervisor.networkReport(report, failure: nil, metadata: try routedMetadata(dns: []), retained: 0)?.dns == nil)
        // A failed apply carries no DNS state and so no skips.
        #expect(EngineSupervisor.networkReport(report, failure: .deadline, metadata: special, retained: 0)?.dnsSkippedDomains == [])
    }

    @Test("M3 D5: a driver's plan shows with configured, failure and cleanup labels, never with held; a readiness-pending driver shows nothing")
    func driverPlan() throws {
        let routes = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [gatewayNet], protections: [], reusedHostRoutes: [],
                                         skipped: [], dnsServersNotApplied: 0, dnsDomainsNotApplied: 0)
        let report = RouteSliceApplier.Report(plan: routes, installed: [gatewayNet], foreignRoutes: [])
        let metadata = try routedMetadata(dns: ["198.51.100.53", "192.0.2.1"], split: ["corp.test", "local"])
        let dnsPlan = RouteSliceDNSPlan.Plan(
            servers: [IPAddressLiteral(rawValue: "198.51.100.53")!], serverRoutes: [], matchDomains: [DNSDomain(rawValue: "corp.test")!],
            skippedServers: [.init(server: IPAddressLiteral(rawValue: "192.0.2.1")!, reason: .routedElsewhere)], skippedDomains: [])
        let shown = try #require(EngineSupervisor.reportedPlan(dnsPlan))
        #expect(shown.servers.map(\.rawValue) == ["198.51.100.53"] && shown.matchDomainCount == 1
            && shown.firstMatchDomain?.rawValue == "corp.test" && shown.skippedServers == [.init(server: IPAddressLiteral(rawValue: "192.0.2.1")!, reason: .routedElsewhere)])
        for (label, state) in [(ResolverLifecycle.Label.dnsConfigured, EngineNetworkReport.DNSState.configured), (.dnsFailed, .failed),
                               (.dnsFailedCleanupPending, .failedCleanupPending), (.cleanupPending, .cleanupPending)] {
            let wire = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0,
                                                                   dnsLabel: label, dnsPlan: shown))
            #expect(wire.dns == state && wire.dnsPlan == shown)
            #expect(wire.dnsSkippedDomains == [.init(domain: DNSDomain(rawValue: "local")!, reason: .specialPurpose)])
        }
        // A failure before any driver: the label alone.
        #expect(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0, dnsLabel: .dnsFailed)?.dnsPlan == nil)
        // Still proving readiness: no state, no plan, no skips.
        let pending = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0,
                                                                  dnsLabel: ResolverLifecycle.Label.none, dnsPlan: shown))
        #expect(pending.dns == nil && pending.dnsPlan == nil && pending.dnsSkippedDomains.isEmpty)
        // Held never carries a plan, even if one is passed.
        let held = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0, dnsPlan: shown))
        #expect(held.dns == .publicationHeld && held.dnsPlan == nil)
        // M3 D3c: the diagnosis rides with a lifecycle state only.
        let diagnosis = try EngineNetworkReport.DNSDiagnosis(failure: .notReady, added: true, gradedPolls: 4, evidenceMisses: 1,
                                                             ungradedPolls: 0, lastPoll: .failed([.notRendered]))
        let failed = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0,
                                                                 dnsLabel: .dnsFailed, dnsPlan: shown, dnsDiagnosis: diagnosis))
        #expect(failed.dns == .failed && failed.dnsDiagnosis == diagnosis)
        for label in [ResolverLifecycle.Label.none, nil] {
            let quiet = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: metadata, retained: 0,
                                                                    dnsLabel: label, dnsPlan: shown, dnsDiagnosis: diagnosis))
            #expect(quiet.dnsDiagnosis == nil)
        }
    }

    @Test("M3 D5: every server and domain reason maps to a distinct wire token; a maximal metadata plan fits the wire bounds")
    func reportedPlanBounds() throws {
        let serverReasons: [RouteSliceDNSPlan.ServerReason] = [.familyUnavailable, .linkLocal, .specialPurpose, .systemResolver, .excluded,
                                                               .localNetwork, .gateway, .helperHost, .protected, .routedElsewhere,
                                                               .noUsableRoute, .overCap]
        #expect(Set(serverReasons.map(EngineSupervisor.wireServerReason)).count == EngineNetworkReport.DNSServerSkipReason.allCases.count)
        let domainReasons: [RouteSliceDNSPlan.DomainReason] = [.specialPurpose, .requiresVPNWideDNS, .tooMany, .serversUnreachable]
        #expect(Set(domainReasons.map(EngineSupervisor.wireDomainReason)) == Set(EngineNetworkReport.DNSDomainSkipReason.allCases).subtracting([.notApproved, .heldByOtherVPN]))
        // Every metadata domain accepted, every server usable: within bounds.
        let domains = (0..<EngineNetworkMetadata.maximumSplitDNSDomains).map { DNSDomain(rawValue: "d\($0).corp.test")! }
            + [DNSDomain(rawValue: "corp.test")!]
        let servers = ["198.51.100.53", "198.51.100.54", "198.51.100.55"].map { IPAddressLiteral(rawValue: $0)! }
        let maximal = RouteSliceDNSPlan.Plan(servers: servers, serverRoutes: [], matchDomains: domains, skippedServers: [], skippedDomains: [])
        #expect(EngineSupervisor.reportedPlan(maximal)?.matchDomainCount == 33)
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

    @Test("without the gateway's routes only the user's are installed, also one that the gateway sends too; the status still says what it sent")
    func gatewayRoutesOff() async throws {
        let fixture = try routedFixture(), sent = try routedMetadata()
        let (lease, runner) = try await startSlice(fixture, metadata: sent, added: ["198.51.100.0/25"], usesRoutes: false)
        let status = try #require(sliceStatus(fixture, lease))
        #expect(status.engineState == .up && status.metadata == sent && status.network?.installedRouteCount == 1)
        #expect(status.network?.usesGatewayRoutes == false && status.network?.usesGatewayNames == true)
        #expect(fixture.harness.routes.operations.contains(.add(otherNet)) && !fixture.harness.routes.operations.contains(.add(gatewayNet)))
        // Other routes of the gateway at a reconnect change nothing: they are not used.
        runner.push(.reconnecting)
        let other = try routedMetadata(includes: ["192.0.2.0/24"])
        runner.push(.metadata(other))
        #expect(await eventually { sliceStatus(fixture, lease)?.metadata == other && sliceStatus(fixture, lease)?.engineState == .up })
        #expect(sliceStatus(fixture, lease)?.network?.installedRouteCount == 1 && sliceStatus(fixture, lease)?.network?.failure == nil)
        // Its excludes are used, so another one ends the attempt.
        runner.push(.reconnecting)
        runner.push(.metadata(try routedMetadata(includes: ["192.0.2.0/24"], excludes: ["198.51.100.0/28"])))
        #expect(await eventually { sliceStatus(fixture, lease)?.exitReason == .networkApplyFailed })
        #expect(sliceStatus(fixture, lease)?.network?.failure == .changed)
    }

    @Test("an OpenVPN start keeps the user's choice to use neither the server's routes nor its names")
    func openVPNGatewaySwitches() async throws {
        let fixture = try routedFixture(), sent = try routedMetadata(split: ["corp.test"])
        let lease = try fixture.lease(profileA, 1)
        _ = try await startOpenVPNSlice(fixture, lease, metadata: sent, added: ["198.51.100.0/25"], usesNames: false, usesRoutes: false)
        let status = try #require(sliceStatus(fixture, lease))
        #expect(status.engineState == .up && status.metadata == sent && status.network?.installedRouteCount == 1)
        #expect(status.network?.usesGatewayRoutes == false && status.network?.usesGatewayNames == false)
        #expect(fixture.harness.routes.operations.contains(.add(otherNet)) && !fixture.harness.routes.operations.contains(.add(gatewayNet)))
    }

    @Test("without the gateway's routes: a cut list still ends the attempt, and without any added route the VPN is up with none")
    func gatewayRoutesOffLimits() async throws {
        let cut = try routedFixture()
        let (first, _) = try await startSlice(cut, metadata: try routedMetadata(overflow: .routePrefixes), added: ["198.51.100.0/25"], usesRoutes: false)
        #expect(await eventually { sliceStatus(cut, first)?.exitReason == .networkApplyFailed })
        #expect(sliceStatus(cut, first)?.network?.failure == .metadataOverflow)
        let bare = try routedFixture()
        let (second, _) = try await startSlice(bare, metadata: try routedMetadata(), usesRoutes: false)
        #expect(sliceStatus(bare, second)?.engineState == .up && sliceStatus(bare, second)?.network?.installedRouteCount == 0)
        #expect(!bare.harness.routes.operations.contains(.add(gatewayNet)) && !bare.harness.routes.operations.contains(.add(otherNet)))
    }

    /// M2a of PRD #5: a fact for the user, never a reason to change anything.
    @Test("a reconnect with another offer of all traffic is reported and changes nothing")
    func reconnectOffer() async throws {
        let fixture = try routedFixture()
        let (lease, runner) = try await startSlice(fixture, metadata: try routedMetadata(offer: .none))
        #expect(sliceStatus(fixture, lease)?.metadata?.allTrafficIPv4 == AllTrafficOffer.none)
        func writes() -> [RouteTableDouble.Operation] {
            fixture.harness.routes.operations.filter { operation in
                switch operation {
                case .add, .change, .delete: true
                case .get, .routes: false
                }
            }
        }
        let before = writes()
        for offer in [AllTrafficOffer.byProtocol, .explicit, .unclear, .none] {
            runner.push(.reconnecting)
            runner.push(.metadata(try routedMetadata(offer: offer)))
            #expect(await eventually {
                let status = sliceStatus(fixture, lease)
                return status?.metadata?.allTrafficIPv4 == offer && status?.engineState == .up
            })
            let kept = try #require(sliceStatus(fixture, lease))
            #expect(kept.network?.failure == nil && kept.network?.installedRouteCount == 2 && kept.exitReason == nil)
        }
        #expect(!before.isEmpty && writes() == before)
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

// MARK: - Scoped DNS through the supervisor (M3 D2c-2)

/// The owner of a planted activation file is always there.
private struct LivingOwnerProbe: FixtureOwnerProbe {
    func isAlive(_ owner: FixtureDNSActivation.Owner) -> Bool { true }
}

/// The fixture's own ledger, which also counts how often the approvals are
/// read. `onRead` gets the number of the read (from 1), runs before it and
/// outside every lock, and may act: take the approval back, or stop the engine.
private final class CountedApprovalReads: EngineLeaseLedger, @unchecked Sendable {
    private let base: LeaseCoordinator
    private let lock = NSLock()
    private var calls = 0
    private var stored: (@Sendable (Int) -> Void)?
    var onRead: (@Sendable (Int) -> Void)? {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }

    init(_ base: LeaseCoordinator) { self.base = base }

    func checkLease(profileID: ProfileID, leaseID: LeaseID, capability: UnsafeRawBufferPointer) -> EngineLeaseCheck { base.checkLease(profileID: profileID, leaseID: leaseID, capability: capability) }
    func claimLease(profileID: ProfileID, leaseID: LeaseID, for connection: EngineConnectionToken) -> Bool { base.claimLease(profileID: profileID, leaseID: leaseID, for: connection) }
    func occupiedEngineResources() -> (units: Set<Int>, identities: Set<UInt32>) { base.occupiedEngineResources() }
    func reserveEngine(_ intent: EngineIntent) -> EngineReservation { base.reserveEngine(intent) }
    func recordEngineProcess(leaseID: LeaseID, attemptID: AttemptID, process: EngineProcessIdentity) -> Bool { base.recordEngineProcess(leaseID: leaseID, attemptID: attemptID, process: process) }
    func writeEngineIdentityFile(leaseID: LeaseID, bytes: UnsafeRawBufferPointer, uid: UInt32, gid: UInt32) throws -> Int32 { try base.writeEngineIdentityFile(leaseID: leaseID, bytes: bytes, uid: uid, gid: gid) }
    func removeEngineIdentityFile(leaseID: LeaseID) -> Bool { base.removeEngineIdentityFile(leaseID: leaseID) }
    func updateProtectionRoutes(leaseID: LeaseID, attemptID: AttemptID, routes: [LeaseJournalSnapshot.ProtectionRoute]) -> Bool { base.updateProtectionRoutes(leaseID: leaseID, attemptID: attemptID, routes: routes) }
    func transferProtectionRoute(key: String, from source: LeaseID, attempt sourceAttempt: AttemptID, to target: LeaseID, attempt targetAttempt: AttemptID) -> Bool { base.transferProtectionRoute(key: key, from: source, attempt: sourceAttempt, to: target, attempt: targetAttempt) }
    func dnsRecords(leaseID: LeaseID, attemptID: AttemptID) -> DNSRecordsRead { base.dnsRecords(leaseID: leaseID, attemptID: attemptID) }
    func fixtureActivation(now: Int64, probe: any FixtureOwnerProbe) -> FixtureActivationRead { base.fixtureActivation(now: now, probe: probe) }
    func dnsApprovals(uid: UInt32?, profileID: ProfileID, now: Int64) -> DNSApprovals {
        let (count, hook) = lock.withLock { calls += 1; return (calls, stored) }
        hook?(count)
        return base.dnsApprovals(uid: uid, profileID: profileID, now: now)
    }
    func saveDNSApproval(_ approval: DNSApproval) -> LeaseStore.ApprovalWrite { base.saveDNSApproval(approval) }
    func narrowDNSApproval(uid: UInt32, profileID: ProfileID, to gateways: ProfileGateways) -> Bool { base.narrowDNSApproval(uid: uid, profileID: profileID, to: gateways) }
    func takeBackDNSApproval(uid: UInt32, profileID: ProfileID, now: Int64) -> LeaseStore.TakingBack { base.takeBackDNSApproval(uid: uid, profileID: profileID, now: now) }
    func hasDNSResolver(profileID: ProfileID) -> Bool { base.hasDNSResolver(profileID: profileID) }
    func proposePilot(_ proposal: DNSPilotProposal) -> Bool { base.proposePilot(proposal) }
    func withdrawPilotProposal(uid: UInt32, profileID: ProfileID) { base.withdrawPilotProposal(uid: uid, profileID: profileID) }
    func dnsGuardPrefixes(excludingLease leaseID: LeaseID) -> [IPPrefix] { base.dnsGuardPrefixes(excludingLease: leaseID) }
    func dnsResolverLeases(excludingLease leaseID: LeaseID) -> [LeaseID: AttemptID] { base.dnsResolverLeases(excludingLease: leaseID) }
    func updateDNSRecords(leaseID: LeaseID, attemptID: AttemptID, resolvers: [LeaseJournalSnapshot.Resolver]?, guards: [LeaseJournalSnapshot.Guard]?) -> Bool { base.updateDNSRecords(leaseID: leaseID, attemptID: attemptID, resolvers: resolvers, guards: guards) }
    func clearEngine(leaseID: LeaseID, attemptID: AttemptID, quarantining uid: UInt32?) -> Bool { base.clearEngine(leaseID: leaseID, attemptID: attemptID, quarantining: uid) }
    func protectionRoutes(leaseID: LeaseID, attemptID: AttemptID) -> [LeaseJournalSnapshot.ProtectionRoute] { base.protectionRoutes(leaseID: leaseID, attemptID: attemptID) }
    func allProtectionRoutes() -> [LeaseJournalSnapshot.ProtectionRoute] { base.allProtectionRoutes() }
    func journaledAttempt(leaseID: LeaseID) -> AttemptID? { base.journaledAttempt(leaseID: leaseID) }
    func journaledEngines() -> [(leaseID: LeaseID, attemptID: AttemptID, interfaceUnit: Int)] { base.journaledEngines() }
    func markCleanupPending(leaseID: LeaseID, attemptID: AttemptID) { base.markCleanupPending(leaseID: leaseID, attemptID: attemptID) }
    func isQuarantined(_ uid: UInt32) -> Bool { base.isQuarantined(uid) }
    func quarantine(_ uid: UInt32) -> Bool { base.quarantine(uid) }
    func journaledEngineIdentities() -> [UInt32] { base.journaledEngineIdentities() }
    func releaseQuarantine(_ uid: UInt32) -> Bool { base.releaseQuarantine(uid) }
}

/// A route-slice fixture whose engine can publish scoped DNS: store and
/// guard doubles, a count of the approval reads, a fixed wall
/// clock, and a rendering script (`body` over its directory, or a dump that
/// renders the entry).
private final class DNSFixture: @unchecked Sendable {
    static let wall: Int64 = 1_800_000_000
    let store = ResolverStoreDouble()
    let table = GuardTableDouble()
    /// Kept here: the supervisor holds its ledger weakly.
    let approvalReads: CountedApprovalReads
    /// Every session the engine opened, in order.
    let sessions = Locked<[ResolverStoreDouble.Session]>([])
    /// Runs on each new session before the engine uses it.
    var onSession: (@Sendable (ResolverStoreDouble.Session) -> Void)? {
        get { hook.value }
        set { hook.set(newValue) }
    }
    private let hook = Locked<(@Sendable (ResolverStoreDouble.Session) -> Void)?>(nil)
    /// Guard writes made while the network section was free.
    let outsideWrites = Locked(0)
    /// Added to the supervisor's monotonic clock, to reach 15 s revalidations quickly.
    let clockOffset = Locked<Duration>(.zero)
    /// Seconds the wall clock moved since the fixture was made.
    let wallOffset = Locked<Int64>(0)
    /// Runs at the start of every `environment.now()` call, on the caller's thread.
    let onNow = Locked<(@Sendable () -> Void)?>(nil)
    let directory: URL
    let fixture: EngineFixture

    /// `reapTimeout` is long, so that a busy Mac does not end the attempt before
    /// its clean-up: the next start would be refused until that is done. Only
    /// a test in which something hangs on purpose takes a short one.
    /// A VPN's entry that macOS does not render goes after 10 seconds, so a test
    /// with two VPNs names the second one's (`renderedForSecond`) as well.
    init(alsoRendered: [String] = [], renderedForSecond: [String] = [], body: ((String) -> String)? = nil, reapTimeout: Duration = .seconds(10), withholdKill: Bool = false,
         routeCheckInterval: Duration? = nil, networkApplyTimeout: Duration? = nil, scheduler: (any EngineScheduler)? = nil) throws {
        directory = TestFolders.run.appendingPathComponent("zeo-dns-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let more = alsoRendered.map { ($0, "198.51.100.53") } + renderedForSecond.map { ($0, "203.0.113.153") }
        let added = more.enumerated().map { index, entry in
            """

            resolver #\(index + 3)
              domain   : \(entry.0)
              nameserver[0] : \(entry.1)
              flags    : Supplemental, Request A records
              reach    : 0x00000002 (Reachable)
              order    : 100000

            """
        }.joined()
        let dump = """
            DNS configuration

            resolver #1
              nameserver[0] : 192.0.2.1
              flags    : Request A records
              reach    : 0x00020002 (Reachable,Directly Reachable Address)

            resolver #2
              domain   : corp.test
              nameserver[0] : 198.51.100.53
              flags    : Supplemental, Request A records
              reach    : 0x00000002 (Reachable)
              order    : 100000
            \(added)
            DNS configuration (for scoped queries)

            resolver #1
              nameserver[0] : 192.0.2.1
              if_index : 4 (en0)
              flags    : Scoped, Request A records
              reach    : 0x00020002 (Reachable,Directly Reachable Address)

            """
        try dump.write(toFile: directory.appendingPathComponent("dump").path, atomically: false, encoding: .utf8)
        let script = directory.appendingPathComponent("tool").path
        let text = body?(directory.path) ?? "exec /bin/cat '\(directory.path)/dump'"
        try ("#!/bin/sh\n" + text + "\n").write(toFile: script, atomically: false, encoding: .utf8)
        guard chmod(script, 0o755) == 0 else { throw POSIXError(.EPERM) }
        let store = self.store, table = self.table, sessions = self.sessions, hook = self.hook
        let offset = clockOffset, onNow = self.onNow, wallOffset = self.wallOffset
        fixture = try EngineFixture(configure: { environment in
            if let routeCheckInterval { environment.routeCheckInterval = routeCheckInterval }
            if let scheduler { environment.scheduler = scheduler }
            environment.now = {
                onNow.value?()
                return ContinuousClock.now + offset.value
            }
            environment.resolverStore = {
                let session = store.session()
                sessions.set(sessions.value + [session])
                hook.value?(session)
                return session
            }
            environment.guardTable = table
            environment.fixtureOwnerProbe = LivingOwnerProbe()
            environment.wallSeconds = { DNSFixture.wall + wallOffset.value }
            environment.renderingReader = {
                guard withholdKill else { return ResolverRenderingReader(executable: script) }
                return ResolverRenderingReader(executable: script, now: { .now }, signal: { _, _ in 0 }, reapGrace: .milliseconds(50))
            }
            environment.reapTimeout = reapTimeout
            if let networkApplyTimeout { environment.networkApplyTimeout = networkApplyTimeout }
        })
        approvalReads = CountedApprovalReads(fixture.coordinator)
        fixture.supervisor.attach(ledger: approvalReads)
        try fixture.harness.routes.add(defaultRoute)
        // Lookups select the longest prefix over the routes and the guards,
        // so an installed guard takes every address no longer route covers.
        fixture.harness.routes.longestPrefixWith = { table.rows }
        // A guard write while the network section is free would race route
        // ownership: probe the section (a busy one refuses a 5 ms wait).
        let network = fixture.supervisor.network, outside = outsideWrites
        table.onWrite = {
            if network.withSection(until: .now + .milliseconds(5), { _ in true }) != nil { outside.set(outside.value + 1) }
        }
    }

    /// The user's yes in the app to `servers` and the gateway's name, at the
    /// fixture's start request; `pin` and `servers` can be made not to match.
    /// It has no end: a test of an expiry takes a `grant`.
    func approve(pin: String = "pin-sha256:" + String(repeating: "A", count: 43) + "=", servers: [String] = ["198.51.100.53"]) throws {
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443), pin = try #require(ServerPin(rawValue: pin))
        let subject = try #require(DNSPilotSubject(profileID: profileA, endpoint: endpoint, serverPin: pin, servers: servers.map(address),
                                                   domains: [DNSDomain(rawValue: "corp.test")!]))
        let gateways = try #require(ProfileGateways(endpoints: [endpoint], keys: [pin]))
        let yes = try #require(DNSApproval.Yes(subject, gateways: gateways, approvedAt: Self.wall))
        let approval = try #require(DNSApproval(uid: 501, profileID: profileA, decidedAt: Self.wall, decision: .approved([yes])))
        #expect(fixture.coordinator.saveDNSApproval(approval) == .saved)
    }

    /// The user takes that yes back: on disk only, as a running attempt reads it.
    func takeBack() {
        #expect(fixture.coordinator.takeBackDNSApproval(uid: 501, profileID: profileA, now: Self.wall) == .takenBack)
    }

    /// Plants `<root>/fixture-dns/activation.json` for the fixture's start
    /// request, for the two tests of what only that file can do.
    func activate() throws {
        let entry = "{\"profileID\":\"\(profileA.rawValue)\",\"endpoint\":{\"host\":\"vpn.example.com\",\"port\":443},"
            + "\"serverPin\":\"pin-sha256:\(String(repeating: "A", count: 43))=\",\"servers\":[\"198.51.100.53\"],\"domains\":[\"corp.test\"],\"unusedPartners\":[\"198.51.100.52\"]}"
        let owner = "{\"runID\":\"0000feed-0000-4000-8000-0000000000d2\",\"pid\":4242,\"startSeconds\":1700000000,\"startMicroseconds\":7}"
        let text = "{\"version\":2,\"expiresAt\":\(Self.wall + 600),\"owner\":\(owner),\"entries\":[\(entry)]}"
        let folder = fixture.sandbox.root + "/fixture-dns"
        guard mkdir(folder, 0o700) == 0, FileManager.default.createFile(atPath: folder + "/activation.json", contents: Data(text.utf8)),
              chmod(folder + "/activation.json", 0o600) == 0 else { throw POSIXError(.EIO) }
    }

    /// Plants `<root>/dns-pilot/grant.json` for the same request; nil `uid`
    /// arms the pilot without a grant.
    func grant(uid: UInt32? = 501, servers: [String] = ["198.51.100.53"], domains: [String] = ["corp.test"], expiresIn: Int64 = 600,
               own: [String] = [], extra: [String] = [], second: (servers: [String], domains: [String])? = nil, secondExtra: [String] = [], id: UUID = UUID()) throws {
        let folder = fixture.sandbox.root + "/dns-pilot"
        if mkdir(folder, 0o700) != 0, errno != EEXIST { throw POSIXError(.EIO) }
        guard let uid else { return }
        func entry(_ profile: ProfileID, _ servers: [String], _ domains: [String], own: [String] = [], _ extra: [String]) throws -> DNSPilotSubject {
            try #require(DNSPilotSubject(profileID: profile, endpoint: try VPNEndpoint(host: "vpn.example.com", port: 443),
                                         serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
                                         servers: servers.map(address), domains: domains.map { DNSDomain(rawValue: $0)! },
                                         profileDomains: own.map { DNSDomain(rawValue: $0)! },
                                         extraDomains: extra.map { DNSDomain(rawValue: $0)! }))
        }
        var entries = [try entry(profileA, servers, domains, own: own, extra)]
        if let second { entries.append(try entry(profileB, second.servers, second.domains, secondExtra)) }
        let grant = try #require(DNSPilotGrant(id: id, uid: uid, issuedAt: Self.wall - 1, expiresAt: Self.wall + expiresIn, entries: entries))
        let path = folder + "/grant.json"
        try? FileManager.default.removeItem(atPath: path)
        guard FileManager.default.createFile(atPath: path, contents: try grant.encoded()), chmod(path, 0o600) == 0 else { throw POSIXError(.EIO) }
    }

    func status(_ lease: CreatedLease) -> EngineStatusResult? { sliceStatus(fixture, lease) }

    var serverHostAdds: Int { fixture.harness.routes.operations.filter { $0 == .add(serverHost) }.count }

    deinit { try? FileManager.default.removeItem(at: directory) }
}

@Suite("Route slice: scoped DNS through the supervisor")
struct RouteSliceScopedDNSTests {
    private let pushed: EngineNetworkMetadata

    init() throws { pushed = try routedMetadata(split: ["corp.test"]) }

    @Test("a matching approval: guards and resolver are added before up, readiness reports configured, a stop removes both")
    func configured() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        // What the app would have been told at each write; nil without a
        // supervisor, which is a failure below.
        let fixture = rig.fixture, lease = try fixture.lease(profileA, 1)
        let guards = Locked<[EngineState?]>([]), resolvers = Locked<[EngineState?]>([])
        let state: @Sendable () -> EngineState? = { [weak supervisor = fixture.supervisor] in
            supervisor.flatMap { sliceStatus($0, lease)?.engineState }
        }
        let chained = rig.table.onWrite
        rig.table.onWrite = {
            chained?()
            guards.set(guards.value + [state()])
        }
        rig.onSession = { $0.onAdd = { resolvers.set(resolvers.value + [state()]) } }
        guard case .success = fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                                       connection: fixture.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(pushed))
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(guards.value == [.starting] && resolvers.value == [.starting])
        // M3 D5: the status names the published plan.
        let plan = rig.status(lease)?.network?.dnsPlan
        #expect(plan?.servers.map(\.rawValue) == ["198.51.100.53"] && plan?.matchDomainCount == 1 && plan?.skippedServers == [])
        #expect(rig.store.keys.count == 1 && rig.table.rows.count == 1)
        // The host routes of the server and its neighbour are counted with the two pushed ones.
        for route in [serverHost, partnerHost] { #expect(rig.fixture.harness.routes.rows.contains(RouteTableDouble.row(for: route))) }
        #expect(rig.status(lease)?.network?.installedRouteCount == 4)
        let journaled = try rig.fixture.journalEngine(lease)?.network
        #expect(journaled?.resolvers?.count == 1 && journaled?.guards?.count == 1)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        #expect(try rig.fixture.journalEngine(lease) == nil)
    }

    @Test("a runner that ends itself in a reconnect and says why: the reason stays unless a stop came first, and nothing of the VPN is left",
          arguments: [false, true])
    func endedInAReconnectWithAReason(stopFirst: Bool) async throws {
        let rig = try DNSFixture()
        // As the kernel does: an interface that goes away takes its routes with it.
        let routes = rig.fixture.harness.routes
        rig.fixture.harness.interfaces.onClose = { _ in routes.purge(interfaceIndex: gatewayNet.interfaceIndex) }
        try rig.approve()
        let (lease, runner) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        if stopFirst {
            runner.obeysStop = false
            _ = rig.fixture.stop(lease, profileA, attempt(1))
        }
        // The stall watchdog's last frame, then its exit status.
        runner.push(.exited(.gatewayUnreachable))
        runner.end(.exited(70))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.status(lease)?.exitReason == (stopFirst ? nil : .gatewayUnreachable))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == nil })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        let rows = rig.fixture.harness.routes.rows
        for route in [protection, gatewayNet, otherNet, serverHost, partnerHost] { #expect(!rows.contains(RouteTableDouble.row(for: route))) }
    }

    @Test("no approval, one that does not match, or a server no tunnel route covers: publication held, nothing written",
          arguments: [0, 1, 2, 3])
    func held(variant: Int) async throws {
        let rig = try DNSFixture()
        var metadata = pushed
        switch variant {
        case 1: try rig.approve(pin: "pin-sha256:" + String(repeating: "B", count: 42) + "A=")
        case 2: try rig.approve(servers: ["198.51.100.54"])
        case 3:
            // Approved, but outside 198.51.100.0/25: it would need a server host route.
            metadata = try routedMetadata(dns: ["198.51.100.153"], split: ["corp.test"])
            try rig.approve(servers: ["198.51.100.153"])
        default: break
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: metadata)
        #expect(rig.status(lease)?.engineState == .up)
        #expect(rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0)
        #expect(try rig.fixture.journalEngine(lease)?.network?.guards?.isEmpty ?? true)
    }

    private var partnerHost: RouteRequest {
        RouteRequest(prefix: prefix("198.51.100.52/32"), gateway: serverHost.gateway, interfaceIndex: serverHost.interfaceIndex, scoped: false)
    }

    @Test("a pilot grant: the undeclared partner is pinned to the tunnel before the guard, and DNS becomes configured")
    func pilotConfigured() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let routes = rig.fixture.harness.routes
        #expect(routes.rows.contains(RouteTableDouble.row(for: serverHost)) && routes.rows.contains(RouteTableDouble.row(for: partnerHost)))
        #expect(rig.status(lease)?.network?.installedRouteCount == 4 && rig.table.rows.count == 1)
        #expect(rig.outsideWrites.value == 0)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("names added to a pilot grant are published with the gateway's own, to the same servers, and withdrawn together")
    func pilotAddedNames() async throws {
        let rig = try DNSFixture(alsoRendered: ["extra.test"])
        try rig.grant(extra: ["extra.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.status(lease)?.network?.dnsPlan?.matchDomainCount == 2)
        let key = try #require(rig.store.keys.first)
        let expected = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [DNSDomain(rawValue: "corp.test")!, DNSDomain(rawValue: "extra.test")!],
                                         interfaceName: nil)
        #expect(rig.store.keys.count == 1 && rig.store.value(key) == .entry(expected))
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("names of the profile: published once approved, also when the gateway names nothing itself; the status lists them", arguments: [true, false])
    func profileNames(gatewayNames: Bool) async throws {
        let rig = try DNSFixture(alsoRendered: ["extra.test"])
        try rig.grant(domains: gatewayNames ? ["corp.test"] : [], own: ["extra.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: gatewayNames ? pushed : try routedMetadata(), names: ["extra.test"])
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.status(lease)?.network?.dnsPlan?.matchDomainCount == (gatewayNames ? 2 : 1))
        #expect(rig.status(lease)?.network?.addedDomains.map(\.rawValue) == ["extra.test"])
        let key = try #require(rig.store.keys.first)
        let expected = try ResolverEntry(servers: [address("198.51.100.53")],
                                         matchDomains: ((gatewayNames ? ["corp.test"] : []) + ["extra.test"]).map { DNSDomain(rawValue: $0)! }, interfaceName: nil)
        #expect(rig.store.value(key) == .entry(expected))
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a name of the profile that is not approved is left out alone, and asked for; a changed name of the gateway still holds everything",
          arguments: [("extra.test", false), ("a." + "corp.test", false), ("extra.test", true)])
    func profileNameNotApproved(name: String, gatewayChanged: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant(domains: [gatewayChanged ? "lab.test" : "corp.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, names: [name])
        if gatewayChanged {
            #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .publicationHeld)
            #expect(rig.store.keys.isEmpty && rig.table.installs == 0)
        } else {
            #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
            let expected = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [DNSDomain(rawValue: "corp.test")!], interfaceName: nil)
            #expect(try rig.store.value(#require(rig.store.keys.first)) == .entry(expected))
            #expect(rig.status(lease)?.network?.dnsSkippedDomains == [.init(domain: DNSDomain(rawValue: name)!, reason: .notApproved)])
        }
        let path = rig.fixture.sandbox.root + "/dns-pilot/" + DNSPilotProposal.fileName(for: profileA.rawValue)
        let proposal = try #require(DNSPilotProposal.parse(try Data(contentsOf: URL(fileURLWithPath: path))))
        #expect(proposal.subject.domains.map(\.rawValue) == ["corp.test"] && proposal.subject.profileDomains.map(\.rawValue) == [name])
    }

    @Test("the user's DNS servers take the gateway's place, also when it sends none; the status still says what the gateway sent", arguments: [["192.0.2.53"], []])
    func ownServers(sent: [String]) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let metadata = try routedMetadata(dns: sent, split: ["corp.test"])
        let (lease, runner) = try await startSlice(rig.fixture, metadata: metadata, servers: ["198.51.100.53"])
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let expected = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [DNSDomain(rawValue: "corp.test")!], interfaceName: nil)
        #expect(try rig.store.value(#require(rig.store.keys.first)) == .entry(expected))
        #expect(rig.status(lease)?.metadata == metadata && rig.status(lease)?.network?.ownDNSServers == [address("198.51.100.53")])
        // Other servers of the gateway change nothing: they are not used.
        runner.push(.reconnecting)
        runner.push(.metadata(try routedMetadata(dns: ["192.0.2.54"], split: ["corp.test"])))
        #expect(await eventually { rig.status(lease)?.metadata?.dnsServers == [address("192.0.2.54")] && rig.status(lease)?.engineState == .up })
        // Only a configured entry is read again at its next check, so a second
        // check shows that the first one found nothing wrong.
        for check in 1...2 {
            let before = rig.store.reads
            rig.clockOffset.set((DNSDriver.revalidationInterval + .seconds(1)) * check)
            #expect(await eventually { rig.store.reads > before }, "check \(check)")
        }
        #expect(rig.status(lease)?.network?.dns == .configured)
        #expect(rig.store.keys.count == 1)
    }

    @Test("own DNS servers that are not approved, or that cannot all be used: no DNS, never the gateway's in their place, and never only some",
          arguments: [(["198.51.100.54"], EngineNetworkReport.DNSHold.approvalChanged), (["192.0.2.53"], .ownServerUnusable),
                      (["198.51.100.53", "192.0.2.53"], .ownServerUnusable), (["198.51.100.53", "198.51.100.55"], .approvalChanged)])
    func ownServersNotUsable(servers: [String], hold: EngineNetworkReport.DNSHold) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, servers: servers)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.status(lease)?.network?.dnsHold == hold && rig.status(lease)?.metadata == pushed)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0)
    }

    @Test("without the gateway's names its servers answer only the user's, and nothing waits for the gateway's", arguments: [[String](), ["192.0.2.53"]])
    func gatewayNamesOff(own: [String]) async throws {
        let rig = try DNSFixture(alsoRendered: ["extra.test"])
        try rig.grant(domains: [], own: ["extra.test"])
        // With own servers the gateway's go too.
        let sent = try routedMetadata(dns: own.isEmpty ? ["198.51.100.53"] : own, overflow: .splitDNSDomains, split: ["corp.test"], defaultDomain: "corp.test")
        let (lease, runner) = try await startSlice(rig.fixture, metadata: sent, names: ["extra.test"], servers: own.isEmpty ? [] : ["198.51.100.53"], usesNames: false)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.status(lease)?.metadata == sent && rig.status(lease)?.network?.usesGatewayNames == false)
        #expect(rig.status(lease)?.network?.dnsPlan?.matchDomainCount == 1 && rig.status(lease)?.network?.dnsSkippedDomains.isEmpty == true)
        // Other names of the gateway at a reconnect are no change of what is used.
        runner.push(.reconnecting)
        let other = try routedMetadata(dns: sent.dnsServers.map(\.rawValue), split: ["lab.test"])
        runner.push(.metadata(other))
        #expect(await eventually { rig.status(lease)?.metadata == other && rig.status(lease)?.engineState == .up })
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.status(lease)?.network?.dnsChangedSinceConnect == false && rig.store.keys.count == 1)
    }

    @Test("an approval of the gateway's names and the user's does not cover the user's alone: they wait for a new one")
    func gatewayNamesOffNeedsApproval() async throws {
        let rig = try DNSFixture()
        try rig.grant(own: ["extra.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, names: ["extra.test"], usesNames: false)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.status(lease)?.network?.dnsHold == .approvalChanged && rig.store.keys.isEmpty)
    }

    @Test("without the gateway's names and with none of the user's there is no DNS and no question")
    func noNameLeft() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, usesNames: false)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .notApplied)
        #expect(rig.status(lease)?.network?.dnsProposal == nil && rig.store.keys.isEmpty && rig.table.installs == 0)
    }

    @Test("without the gateway's routes no host route is made for its DNS server: the names are held until an added route leads there", arguments: [false, true])
    func gatewayRoutesOffHoldsNames(added: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, added: added ? ["198.51.100.0/25"] : [], usesRoutes: false)
        #expect(rig.status(lease)?.engineState == .up)
        if added {
            #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        } else {
            #expect(rig.status(lease)?.network?.dns == .publicationHeld && rig.status(lease)?.network?.dnsHold == nil)
            #expect(rig.serverHostAdds == 0 && rig.store.keys.isEmpty && rig.table.installs == 0)
        }
    }

    @Test("one of two own DNS servers loses its route while connected: the whole entry goes, the VPN stays up", arguments: ["198.51.100.53", "198.51.100.61"])
    func ownServerLost(lost: String) async throws {
        let rig = try DNSFixture(), both = ["198.51.100.53", "198.51.100.61"]
        // What macOS lists has both servers too.
        let dump = rig.directory.appendingPathComponent("dump"), one = "nameserver[0] : 198.51.100.53\n"
        let text = try String(contentsOf: dump, encoding: .utf8)
        #expect(text.contains(one))
        try text.replacingOccurrences(of: one, with: one + "  nameserver[1] : 198.51.100.61\n").write(to: dump, atomically: false, encoding: .utf8)
        try rig.grant(servers: both)
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, servers: both)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let entry = try ResolverEntry(servers: both.map(address), matchDomains: [DNSDomain(rawValue: "corp.test")!], interfaceName: nil)
        #expect(try rig.store.value(#require(rig.store.keys.first)) == .entry(entry))
        try rig.fixture.harness.routes.delete(.init(prefix: prefix(lost + "/32"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false))
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        #expect(rig.status(lease)?.network?.dnsDiagnosis?.failure == .routeLost)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.status(lease)?.engineState == .up)
    }

    @Test("an added name macOS does not list for the approved servers: never configured, everything withdrawn")
    func pilotAddedNameNotRendered() async throws {
        let rig = try DNSFixture()
        try rig.grant(extra: ["extra.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        // The helper itself waits 10 seconds (ResolverLifecycle.deadline) before it gives up.
        #expect(await eventually(timeout: .seconds(40)) { rig.status(lease)?.network?.dns == .failed })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.status(lease)?.engineState == .up)
    }

    @Test("the same grant ID and expiry with other added names withdraws every name", arguments: [[String](), ["other.test"]])
    func pilotAddedNamesRewritten(extra: [String]) async throws {
        let rig = try DNSFixture(alsoRendered: ["extra.test"]), id = UUID()
        try rig.grant(extra: ["extra.test"], id: id)
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        try rig.grant(extra: extra, id: id)
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        #expect(rig.status(lease)?.network?.dnsDiagnosis?.failure == .activationRevoked)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.status(lease)?.engineState == .up)
    }

    @Test("a name that competes with the other VPN's is held for the later one, whichever side added it; its other names go in", arguments: [false, true])
    func pilotAddedNameOverlap(laterAdds: Bool) async throws {
        let rig = try DNSFixture(alsoRendered: laterAdds ? [] : ["lab.test"], renderedForSecond: laterAdds ? ["other.test"] : [])
        try rig.grant(domains: ["corp.test"], extra: laterAdds ? [] : ["lab.test"], second: (["203.0.113.153"], [laterAdds ? "other.test" : "a.lab.test"]),
                      secondExtra: laterAdds ? ["corp.test"] : [])
        twoProfiles(rig)
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: ["corp.test"]))
        let first = try #require(rig.store.keys.first)
        let firstEntry = rig.store.value(first)
        #expect(rig.store.keys.count == 1)
        let b = try await startOtherWithDNS(rig, launch: 1, domain: laterAdds ? "other.test" : "a.lab.test")
        #expect(await eventually { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState == .up })
        if laterAdds {
            let report = try #require(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network)
            #expect(report.dnsHold == nil)
            #expect(rig.store.keys.count == 2 && rig.store.keys.contains(first))
            let second = try #require(rig.store.keys.first { $0 != first })
            let rest = try ResolverEntry(servers: [address("203.0.113.153")], matchDomains: [DNSDomain(rawValue: "other.test")!], interfaceName: nil)
            #expect(rig.store.value(second) == .entry(rest))
        } else {
            #expect(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network?.dnsHold == .namesHeld)
            #expect(rig.store.keys == [first])
        }
        #expect(rig.store.value(first) == firstEntry && rig.status(a)?.engineState == .up)
    }

    @Test("a pilot partner route that goes missing withdraws DNS and its guard; the attempt stays up")
    func pilotPartnerLost() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        try rig.fixture.harness.routes.delete(partnerHost)
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        #expect(rig.status(lease)?.network?.dnsDiagnosis?.failure == .routeLost)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.status(lease)?.engineState == .up)
    }

    @Test("no pilot publication: not granted, another user, an expired grant, other servers or domains", arguments: 0...4)
    func pilotHeld(variant: Int) async throws {
        let rig = try DNSFixture()
        switch variant {
        case 0: try rig.grant(uid: nil)
        case 1: try rig.grant(uid: 502)
        case 2:
            try rig.grant(expiresIn: 1)
            rig.wallOffset.set(1)
        case 3: try rig.grant(servers: ["198.51.100.54"])
        default: try rig.grant(domains: ["corp.test", "lab.test"])
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0 && rig.serverHostAdds == 0)
        let reasons: [EngineNetworkReport.DNSHold] = [.notApproved, .notApproved, .approvalExpired, .approvalChanged, .approvalChanged]
        #expect(rig.status(lease)?.network?.dnsHold == reasons[variant])
        // What this connection wants is left for the user to approve, exactly.
        let data = try Data(contentsOf: URL(fileURLWithPath: rig.fixture.sandbox.root + "/dns-pilot/"
            + DNSPilotProposal.fileName(for: profileA.rawValue)))
        let proposal = try #require(DNSPilotProposal.parse(data))
        #expect(proposal.uid == 501 && proposal.subject.servers == [address("198.51.100.53")])
        #expect(proposal.subject.domains.map(\.rawValue) == ["corp.test"] && proposal.subject.endpoint.host == "vpn.example.com")
    }

    @Test("without the administrator's folder, or with a partner the tunnel does not carry, no proposal is written there", arguments: [false, true])
    func pilotNoProposal(armed: Bool) async throws {
        let rig = try DNSFixture()
        if armed { try rig.grant(uid: nil) }
        // The server's own key is pushed, so nothing of this tunnel carries the partner.
        let metadata = armed ? try routedMetadata(includes: ["198.51.100.53/32"], split: ["corp.test"]) : pushed
        let (lease, _) = try await startSlice(rig.fixture, metadata: metadata)
        #expect(rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.status(lease)?.network?.dnsHold == (armed ? .neighbourNotRouted : .notApproved))
        // Only what can work is offered to the app.
        #expect((rig.status(lease)?.network?.dnsProposal == nil) == armed)
        let files = (try? FileManager.default.contentsOfDirectory(atPath: rig.fixture.sandbox.root + "/dns-pilot")) ?? []
        #expect(files.isEmpty && rig.store.keys.isEmpty)
    }

    @Test("an approval for two servers does not cover the one that is left when the other lies in a left-out range")
    func leftOutOneOfTwoServers() async throws {
        let rig = try DNSFixture()
        try rig.grant(servers: ["198.51.100.53", "198.51.100.61"])
        let both = try routedMetadata(dns: ["198.51.100.53", "198.51.100.61"], split: ["corp.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: both, leftOut: ["198.51.100.60/31"])
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsHold == .approvalChanged)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0 && rig.serverHostAdds == 0)
    }

    @Test("a gateway that reports no route: an added one leads to its DNS server, and only an approval publishes it", arguments: [false, true])
    func addedRouteToServer(approved: Bool) async throws {
        let rig = try DNSFixture()
        // A grant for another server stands for "not approved".
        try rig.grant(servers: approved ? ["198.51.100.53"] : ["198.51.100.61"])
        let bare = try routedMetadata(includes: [], split: ["corp.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: bare, added: ["198.51.100.0/24"])
        #expect(rig.status(lease)?.engineState == .up)
        if approved {
            #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        } else {
            #expect(rig.status(lease)?.network?.dnsHold == .approvalChanged && rig.store.keys.isEmpty)
        }
    }

    @Test("a neighbour declared unused, in a range the user leaves out: no guard and no DNS")
    func leftOutUnusedNeighbour() async throws {
        let rig = try DNSFixture()
        try rig.activate()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, leftOut: ["198.51.100.52/32"])
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsHold == .neighbourNotRouted)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0 && rig.status(lease)?.network?.installedRouteCount == splitRouteCount)
    }

    /// The pushed /24, and the seven parts of the pushed /25 around one
    /// left-out address. The part beside it is a single address too, so the
    /// tunnel carries that one without a DNS pin; a pin would raise the count.
    private var splitRouteCount: UInt16 { 8 }

    @Test("a server, or the address next to it, in a range the user leaves out: the VPN is up, no DNS, no pin and no proposal",
          arguments: ["198.51.100.53/32", "198.51.100.52/32"])
    func leftOutServerOrNeighbour(leftOut: String) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed, leftOut: [leftOut])
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.status(lease)?.network?.dnsHold == (leftOut == "198.51.100.52/32" ? .neighbourNotRouted : nil))
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0 && rig.status(lease)?.network?.installedRouteCount == splitRouteCount)
        let left = leftOut == "198.51.100.52/32" ? partnerHost : serverHost, kept = left == serverHost ? partnerHost : serverHost
        let operations = rig.fixture.harness.routes.operations
        #expect(!operations.contains(.add(left)) && operations.filter { $0 == .add(kept) }.count == 1)
        let files = (try? FileManager.default.contentsOfDirectory(atPath: rig.fixture.sandbox.root + "/dns-pilot")) ?? []
        #expect(!files.contains(DNSPilotProposal.fileName(for: profileA.rawValue)))
    }

    @Test("a revoked or replaced grant withdraws the publication", arguments: [false, true])
    func pilotRevoked(replaced: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        if replaced { try rig.grant() } else { #expect(unlink(rig.fixture.sandbox.root + "/dns-pilot/grant.json") == 0) }
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        #expect(rig.status(lease)?.network?.dnsDiagnosis?.failure == .activationRevoked)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    @Test("a reconnect that changes the approved DNS metadata withdraws scoped DNS; the attempt stays up", arguments: [0, 1, 2, 3])
    func reconnectDNS(change: Int) async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let (lease, runner) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let next: EngineNetworkMetadata = switch change {
        case 1: try routedMetadata(dns: ["198.51.100.53", "198.51.100.54"], split: ["corp.test"])
        case 2: try routedMetadata(split: ["corp.test"], defaultDomain: "corp.test")
        // Names were cut off. Unused search names alone change nothing: unusedNamesAtAReconnect.
        case 3: try routedMetadata(overflow: [.splitDNSDomains], split: ["corp.test"])
        default: try routedMetadata(split: ["corp.test"])
        }
        runner.push(.reconnecting)
        runner.push(.metadata(next))
        if change == 0 {
            try await Task.sleep(for: .milliseconds(500))
            #expect(rig.status(lease)?.network?.dns == .configured && rig.store.keys.count == 1)
        } else {
            #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
            #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        }
        #expect(rig.status(lease)?.engineState == .up)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("a reconnect under way holds readiness: never configured, withdrawn at the deadline")
    func reconnectHoldsReadiness() async throws {
        // Renderings wait for a go file, created only once the reconnect is under way.
        let rig = try DNSFixture(body: { dir in "while [ ! -f '\(dir)/go' ]; do /bin/sleep 0.02; done\nexec /bin/cat '\(dir)/dump'" })
        try rig.approve()
        let (lease, runner) = try await startSlice(rig.fixture, metadata: pushed)
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        FileManager.default.createFile(atPath: rig.directory.appendingPathComponent("go").path, contents: nil)
        // Renderings now pass at once: without the reconnect hold this would be configured within a second.
        try await Task.sleep(for: .milliseconds(1_500))
        #expect(rig.status(lease)?.network?.dns != .configured)
        rig.clockOffset.set(.seconds(11))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("configd restarts and takes the split routes: the attempt ends as routesLost, and the release clears key, guard and journal")
    func configdRestartFlushesRoutes() async throws {
        let rig = try DNSFixture(routeCheckInterval: .milliseconds(100))
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        rig.store.restartConfigd()
        let routes = rig.fixture.harness.routes
        for row in routes.rows { if case .link = row.gateway { routes.drop(row) } }
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.status(lease)?.exitReason == .networkApplyFailed && rig.status(lease)?.network?.failure == .routesLost)
        #expect(rig.store.keys.isEmpty)
        // The original session died with configd, so teardown proves nothing
        // and keeps the record; the app's release then proves it through a fresh one.
        let coordinator = rig.fixture.coordinator
        #expect(await eventually {
            let body = send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
            guard case .success = body else { return false }
            return (try? removeOutcome(body)) == .removed
        })
        #expect(rig.table.rows.isEmpty && rig.outsideWrites.value == 0)
    }

    @Test("a new local network holds the DNS server's range: the VPN keeps the route and its DNS, and says so")
    func localNetworkHoldsServer() async throws {
        let rig = try DNSFixture(routeCheckInterval: .milliseconds(100))
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let routes = rig.fixture.harness.routes, snapshot = rig.fixture.harness.snapshot
        let before = routes.rows, keys = rig.store.keys, guards = rig.table.rows, deleted = Locked(0)
        routes.onDelete = { _ in deleted.set(deleted.value + 1) }
        snapshot.lock.withLock { snapshot.lans = [prefix("198.51.100.0/24")] }
        #expect(await eventually {
            rig.status(lease)?.network?.skipped.contains(.init(prefix: prefix("198.51.100.0/25"), reason: .localNetworkKept)) == true
        })
        let dumps = routes.operations.filter { $0 == .routes }.count
        #expect(await eventually { routes.operations.filter { $0 == .routes }.count >= dumps + 6 })
        #expect(deleted.value == 0 && routes.rows == before && rig.store.keys == keys && rig.table.rows == guards)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dns == .configured)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("connected inside a local network of another kind: the VPN has its route, and its DNS server is used")
    func otherLocalNetworkAtConnect() async throws {
        let rig = try DNSFixture(routeCheckInterval: .milliseconds(100))
        // An approved VPN proves its server's neighbour in its own tunnel; a declared one is held in any local network.
        try rig.grant()
        let routes = rig.fixture.harness.routes, snapshot = rig.fixture.harness.snapshot, wide = prefix("198.0.0.0/8")
        routes.place(KernelRoute(prefix: wide, gateway: .link(index: 5), interfaceIndex: 5, flags: UInt32(RTF_UP)))
        snapshot.lock.withLock { snapshot.lans = [wide] }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.status(lease)?.engineState == .up && !rig.store.keys.isEmpty)
        #expect(routes.rows.contains { $0.prefix == prefix("198.51.100.0/25") && $0.interfaceIndex != 5 })
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("the system itself replaced the route the DNS server needs: that is a loss, so the VPN ends and takes its DNS with it")
    func systemReplacedServerRoute() async throws {
        let rig = try DNSFixture(routeCheckInterval: .milliseconds(100))
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let routes = rig.fixture.harness.routes, snapshot = rig.fixture.harness.snapshot, range = prefix("198.51.100.0/25")
        let own = try #require(routes.rows.first { $0.prefix == range })
        let system = KernelRoute(prefix: range, gateway: .link(index: 5), interfaceIndex: 5, flags: UInt32(RTF_UP))
        // Both in one step: no check may see the one without the other.
        _ = rig.fixture.supervisor.network.withSection { _ in
            routes.replace(own, with: system)
            snapshot.lock.withLock { snapshot.lans = [range] }
        }
        #expect(await eventually { rig.status(lease)?.engineState == .exited && rig.store.keys.isEmpty && rig.table.rows.isEmpty })
        #expect(rig.status(lease)?.network?.failure == .routesLost && routes.rows.contains(system))
    }

    @Test("configd restarts while configured: the attempt stays up, DNS failed, the guard goes, nothing re-added; a stop still clears")
    func configdRestart() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let opened = rig.sessions.value.count
        rig.store.restartConfigd()
        rig.clockOffset.set(.seconds(16))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        // The restart's fresh session proved the key gone, and the guard went with it.
        #expect(await eventually { rig.sessions.value.count > opened && rig.table.rows.isEmpty })
        try await Task.sleep(for: .milliseconds(1_500))
        rig.clockOffset.set(.seconds(18))
        try await Task.sleep(for: .milliseconds(300))
        #expect(rig.store.keys.isEmpty && rig.sessions.value.allSatisfy { $0.adds <= 1 })
        #expect(rig.status(lease)?.engineState == .up)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        #expect(rig.table.rows.isEmpty)
    }

    @Test("a teardown that cannot confirm the resolver's removal keeps the attempt journaled, cleanup pending")
    func teardownUnconfirmed() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        // The configured driver is idle: the next store call is teardown's removal.
        // The engine's session is the latest opened (the helper's startup check opens one first).
        let session = try #require(rig.sessions.value.last)
        session.failNext = .unavailable
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        let kept = try #require(try rig.fixture.journalEngine(lease))
        #expect(rig.table.rows.count == 1)
        // DNS first: nothing past it is released while its record stays.
        #expect(kept.network?.resolvers?.count == 1 && kept.network?.protectionRoutes.isEmpty == false)
        #expect(rig.fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
        // Closing the original session still took the temporary value away.
        #expect(rig.store.keys.isEmpty)
        // A later recovery claims through the retained driver: a fresh
        // session proves the resolver gone, the guard goes, the record clears.
        let first = send(rig.fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
        #expect(errorCode(first) == .internalFailure)
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        // The retry deleted the still-applied guard inside the section.
        #expect(rig.table.rows.isEmpty && rig.table.removes >= 1 && rig.outsideWrites.value == 0)
        // The recovery thread may still be finishing: removal answers retryable until it has.
        let coordinator = rig.fixture.coordinator
        #expect(await eventually {
            let body = send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
            guard case .success = body else { return false }
            return (try? removeOutcome(body)) == .removed
        })
    }

    @Test("a retry claim never verifies while the fenced driver's reader child is unreaped")
    func retryWaitsForReaderChild() async throws {
        let rig = try DNSFixture(body: { dir in "echo $$ > '\(dir)/pid'\nexec /bin/sleep 60" }, reapTimeout: .milliseconds(500), withholdKill: true)
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let pidPath = rig.directory.appendingPathComponent("pid").path
        #expect(await eventually { FileManager.default.fileExists(atPath: pidPath) })
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        // At the readiness deadline the read gives up, its kill withheld: the
        // fenced driver's own cleanup removes the DNS state but stays unverified.
        #expect(await eventually(timeout: .seconds(20)) { rig.store.keys.isEmpty && rig.table.rows.isEmpty })
        try await Task.sleep(for: .milliseconds(1_500))
        #expect(try rig.fixture.journalEngine(lease) != nil)
        // The driver is still there, so the helper must not end.
        #expect(!rig.fixture.supervisor.isIdle)
        let first = send(rig.fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
        #expect(errorCode(first) == .internalFailure)
        try await Task.sleep(for: .milliseconds(1_500))
        #expect(try rig.fixture.journalEngine(lease) != nil)
        let text = try String(contentsOfFile: pidPath, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(kill(try #require(pid_t(text)), SIGKILL) == 0)
        _ = send(rig.fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        #expect(await eventually { rig.fixture.supervisor.isIdle })
    }

    @Test("a stop seen before the first guard write: nothing is written, the attempt ends cleanly")
    func stoppedBeforeGuards() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let lease = try rig.fixture.lease(profileA, 1)
        let supervisor = rig.fixture.supervisor, leaseID = lease.leaseID, bytes = lease.capabilityBytes
        // Read 2 is the binding, before the check that guards the first write.
        rig.approvalReads.onRead = { read in
            if read == 2 {
                _ = bytes.withUnsafeBytes { supervisor.stop(profileID: profileA, leaseID: leaseID, attemptID: attempt(1), capability: $0) }
            }
        }
        guard case .success = supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                               connection: rig.fixture.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await rig.fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(pushed))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.table.installs == 0 && rig.store.keys.isEmpty)
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("an approval taken back before a host route, a guard write or the add: a deliberate skip, anything written rolls back",
          arguments: [3, 4, 5, 6])
    func revokedBeforeWrite(lostAt read: Int) async throws {
        let rig = try DNSFixture()
        try rig.approve()
        // Reads 1 and 2 (the first look and the binding) find it. Read 3 is
        // the check before the server's host route, 4 the one before its
        // neighbour's, 5 the one before the one guard write, 6 before the add.
        rig.approvalReads.onRead = { [unowned rig] in if $0 == read { rig.takeBack() } }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.engineState == .up)
        #expect(rig.status(lease)?.network?.dns == .publicationHeld && rig.status(lease)?.network?.dnsHold == .notApproved)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.table.installs == max(0, read - 5))
        let routes = rig.fixture.harness.routes
        #expect(rig.serverHostAdds == min(1, read - 3) && routes.operations.filter { $0 == .add(partnerHost) }.count == (read > 4 ? 1 : 0))
        for route in [serverHost, partnerHost] { #expect(!routes.rows.contains(RouteTableDouble.row(for: route))) }
        #expect(rig.status(lease)?.network?.installedRouteCount == 2)
        #expect(try rig.fixture.journalEngine(lease)?.network?.guards?.isEmpty ?? true)
    }

    @Test("an approval taken back during the final guard dump before the add: zero adds, rolled back")
    func revokedDuringFinalDump() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        // After the one install: dump 1 reads it back, dump 2 is the final one before the add.
        let dumps = Locked(0), table = rig.table
        table.onDump = { [unowned rig] in
            guard table.installs == 1 else { return }
            dumps.set(dumps.value + 1)
            if dumps.value == 2 { rig.takeBack() }
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(dumps.value >= 2)
        #expect(rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.sessions.value.allSatisfy { $0.adds == 0 })
    }

    @Test("a wall clock moved backward during the start cannot extend the binding's expiry: nothing is added")
    func expiryAnchoredAtBinding() async throws {
        let rig = try DNSFixture()
        // Expires 3 s after binding; the apply deadline is 10 s.
        try rig.grant(expiresIn: 3)
        // During the read before the first write (read 3, after the
        // binding): monotonic time passes the expiry while the wall clock
        // stays at the binding's reading.
        let offset = rig.clockOffset
        rig.approvalReads.onRead = { if $0 == 3 { offset.set(.seconds(4)) } }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.network?.dns == .publicationHeld)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.sessions.value.allSatisfy { $0.adds == 0 })
    }

    @Test("expiry reached during the journal read after the read of the grant: the write is still refused")
    func expiryAfterGrantRead() async throws {
        let rig = try DNSFixture()
        try rig.grant(expiresIn: 3)
        // On the start's thread, from the read before the first guard write
        // (read 5): the next monotonic reading is the grant's own
        // check's, the one after it follows the journal read. Time passes the
        // expiry between them, still inside the 10 s apply deadline.
        let offset = rig.clockOffset, thread = Locked<pthread_t?>(nil), readings = Locked(0)
        rig.onNow.set {
            guard let armed = thread.value, pthread_equal(armed, pthread_self()) != 0 else { return }
            readings.set(readings.value + 1)
            if readings.value == 2 { offset.set(.seconds(4)) }
        }
        rig.approvalReads.onRead = { if $0 == 5 { thread.set(pthread_self()) } }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(readings.value >= 2)
        #expect(rig.status(lease)?.network?.dns == .publicationHeld)
        // Refused at the first guard write itself, not by a later check.
        #expect(rig.table.installs == 0)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && rig.sessions.value.allSatisfy { $0.adds == 0 })
    }

    @Test("a proven-clean hard guard failure rolls back and ends the attempt networkApplyFailed")
    func hardFailureEnds() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        rig.table.failEveryInstall = .refused
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.exitReason == .networkApplyFailed })
        #expect(rig.status(lease)?.network?.dns == .failed)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) ?? nil == nil })
        // The apply's protection went with it (tunnel routes go with their interface).
        #expect(!rig.fixture.harness.routes.rows.contains(RouteTableDouble.row(for: protection)))
    }

    @Test("the host routes of the server and its neighbour stand before the first guard write")
    func hostRouteBeforeGuard() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let routes = rig.fixture.harness.routes, table = rig.table, seen = Locked<[Bool]>([]), chained = table.onWrite
        let hosts = [serverHost, partnerHost].map(RouteTableDouble.row(for:))
        table.onWrite = {
            chained?()
            if table.installs == 0 { seen.set(seen.value + hosts.map { routes.rows.contains($0) }) }
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(seen.value == [true, true])
    }

    @Test("a server pushed as its own /32 needs no second route")
    func pushedHostRoute() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        // The wider range carries its neighbour, which has a route of its own.
        let (lease, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.53/32", "198.51.100.0/25"], split: ["corp.test"]))
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.serverHostAdds == 1 && rig.status(lease)?.network?.installedRouteCount == 3)
    }

    /// How the server's host route fails to come into place.
    enum HostRouteFault: CaseIterable { case exists, writeFails, selectedElsewhere, partnerTaken }

    @Test("a host route that cannot be added or verified, or a partner taken meanwhile: DNS failed, the tunnel stays up, no guard",
          arguments: HostRouteFault.allCases)
    func hostRouteFails(fault: HostRouteFault) async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let routes = rig.fixture.harness.routes, snapshot = rig.fixture.harness.snapshot
        switch fault {
        case .exists: routes.failures[.add(serverHost)] = .exists
        case .writeFails: routes.failures[.add(serverHost)] = .timedOut
        case .selectedElsewhere:
            routes.selections[.init(prefix: serverHost.prefix, scope: nil)] = RouteTableDouble.row(for: defaultRoute)
        case .partnerTaken:
            routes.onAdd = { if $0 == serverHost { snapshot.lock.withLock { snapshot.lans = [prefix("198.51.100.52/32")] } } }
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.engineState == .up)
        #expect(rig.status(lease)?.network?.dns == .failed && rig.status(lease)?.network?.failure == nil)
        #expect(rig.status(lease)?.network?.installedRouteCount == 2)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0 && rig.serverHostAdds == 1)
        #expect(!routes.rows.contains(RouteTableDouble.row(for: serverHost)) && !routes.rows.contains(RouteTableDouble.row(for: partnerHost)) && routes.rows.contains(RouteTableDouble.row(for: otherNet)))
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    /// What happens to the host route once the guard is in.
    enum HostRouteLoss: CaseIterable { case gone, replaced }

    @Test("the host route lost between the guard and the resolver add: no add, the guard goes, DNS failed; a foreign row there ends the attempt",
          arguments: HostRouteLoss.allCases)
    func hostRouteLostBeforeAdd(loss: HostRouteLoss) async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let routes = rig.fixture.harness.routes, table = rig.table
        let foreign = KernelRoute(prefix: serverHost.prefix, gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_HOST))
        // The guard-row dumps after the install: the last one precedes the add.
        table.onDump = {
            guard table.installs == 1, table.removes == 0, routes.rows.contains(RouteTableDouble.row(for: serverHost)) else { return }
            routes.drop(RouteTableDouble.row(for: serverHost))
            if loss == .replaced { routes.place(foreign) }
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(table.installs == 1 && table.rows.isEmpty && rig.store.keys.isEmpty)
        #expect(rig.status(lease)?.network?.dns == .failed)
        switch loss {
        case .gone:
            #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.installedRouteCount == 2)
        case .replaced:
            #expect(await eventually { rig.status(lease)?.exitReason == .networkApplyFailed })
            #expect(routes.rows.contains(foreign))
        }
    }

    @Test("a later lease whose gateway is the first lease's DNS server is refused; the first keeps its host route and its DNS")
    func laterGatewayIsServer() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        twoProfiles(rig)
        let a = try await startSecond(rig, launch: 0)
        #expect(await eventually { rig.status(a)?.network?.dns == .configured })
        let network = rig.fixture.supervisor.network, routes = rig.fixture.harness.routes
        let host = try #require(network.snapshot.view.tunnelRoutes.first { $0.dnsServer && $0.route.prefix == serverHost.prefix })
        let b = try rig.fixture.lease(profileB, 2)
        _ = rig.fixture.supervisor.start(try startRequest(b, profile: profileB, attempt: attempt(2), gateway: address("198.51.100.53")),
                                         connection: rig.fixture.connection, routeSlice: true)
        // Refused before its engine launches: the gateway's protection would
        // need the key the first lease holds.
        #expect(await eventually { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.exitReason == .gatewayRouteUnusable })
        #expect(rig.fixture.harness.processes.launches.count == 1 && network.snapshot.lease(b.leaseID) == nil)
        #expect(routes.rows.filter { $0.prefix == serverHost.prefix } == [RouteTableDouble.row(for: host.route)])
        #expect(!routes.operations.contains(.delete(host.route)))
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.dns == .configured)
    }

    @Test("a rollback that cannot prove the host route gone ends the attempt, the route tracked and never reported as a clean skip")
    func hostRouteRollbackUnconfirmed() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let routes = rig.fixture.harness.routes
        routes.selections[.init(prefix: serverHost.prefix, scope: nil)] = RouteTableDouble.row(for: defaultRoute)
        routes.failures[.delete(serverHost)] = .timedOut
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.exitReason == .networkApplyFailed })
        #expect(rig.status(lease)?.network?.dns == .failed && rig.status(lease)?.network?.installedRouteCount == 3)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0)
    }

    /// Distinct tunnel indices, and rows that go with their interface.
    private func twoProfiles(_ rig: DNSFixture) {
        let harness = rig.fixture.harness
        let interfaces = harness.interfaces, routes = harness.routes
        harness.presence.useDistinctIndices()
        harness.presence.answer { interfaces.isOpen($0) ? .present : .absent }
        interfaces.onClose = { if let index = FakeInterfacePresence.distinctIndex($0) { routes.purge(interfaceIndex: index) } }
    }

    /// Profile B, up first with `includes` and no DNS.
    private func startOther(_ rig: DNSFixture, includes: [String]) async throws -> CreatedLease {
        let lease = try rig.fixture.lease(profileB, 2), gateway = address("192.0.2.77")
        guard case .success = rig.fixture.supervisor.start(try startRequest(lease, profile: profileB, attempt: attempt(2), gateway: gateway),
                                                           connection: rig.fixture.connection, routeSlice: true) else {
            throw LeaseTestError.unexpectedBody
        }
        let runner = try #require(await rig.fixture.launchedRunner(0))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.201"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: includes.map(prefix), ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: gateway, overflow: [])))
        let network = rig.fixture.supervisor.network
        #expect(await eventually { network.snapshot.lease(lease.leaseID) != nil })
        return lease
    }

    /// Profile A's slice, by default started beside another engine.
    private func startSecond(_ rig: DNSFixture, launch: Int = 1) async throws -> CreatedLease {
        let lease = try rig.fixture.lease(profileA, 1)
        guard case .success = rig.fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                                           connection: rig.fixture.connection, routeSlice: true) else {
            throw LeaseTestError.unexpectedBody
        }
        let runner = try #require(await rig.fixture.launchedRunner(launch))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(pushed))
        _ = await eventually { [.up, .exited].contains(rig.status(lease)?.engineState) }
        return lease
    }

    /// Profile B pushing its own DNS server, `domain` and `also`.
    private func startOtherWithDNS(_ rig: DNSFixture, launch: Int, domain: String, also: [String] = [], names: [String] = [],
                                   beforeUp: () async throws -> Void = {}) async throws -> CreatedLease {
        let b = try rig.fixture.lease(profileB, 2), gateway = address("192.0.2.77")
        guard case .success = rig.fixture.supervisor.start(try startRequest(b, profile: profileB, attempt: attempt(2), gateway: gateway, names: names),
                                                           connection: rig.fixture.connection, routeSlice: true) else {
            throw LeaseTestError.unexpectedBody
        }
        let runner = try #require(await rig.fixture.launchedRunner(launch))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        try await beforeUp()
        runner.push(.up(try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.201"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [address("203.0.113.153")], defaultDomain: nil, splitDNSDomains: ([domain] + also).map { DNSDomain(rawValue: $0)! },
            ipv4SplitInclude: [prefix("203.0.113.128/25")], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: gateway, overflow: [])))
        _ = await eventually { [.up, .exited].contains(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState) }
        return b
    }

    @Test("a fixture and a pilot publication never share a name, in either order", arguments: [false, true])
    func fixtureAndPilotOverlap(pilotFirst: Bool) async throws {
        let rig = try DNSFixture()
        // Profile A is the fixture's; the grant's entry for it does not match.
        try rig.activate()
        try rig.grant(servers: ["198.51.100.54"], second: (["203.0.113.153"], ["corp.test"]))
        twoProfiles(rig)
        let a: CreatedLease, b: CreatedLease
        if pilotFirst {
            b = try await startOtherWithDNS(rig, launch: 0, domain: "corp.test")
            #expect(rig.store.keys.count == 1)
            a = try await startSecond(rig)
        } else {
            a = try await startSecond(rig, launch: 0)
            #expect(rig.store.keys.count == 1)
            b = try await startOtherWithDNS(rig, launch: 1, domain: "corp.test")
        }
        let first = pilotFirst ? sliceStatus(rig.fixture, b, profile: profileB, attempt: 2) : rig.status(a)
        let later = pilotFirst ? rig.status(a) : sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)
        #expect(first?.engineState == .up && later?.engineState == .up && later?.network?.dnsHold == .namesHeld)
        #expect(rig.store.keys.count == 1)
    }

    @Test("another lease's resolver record with no driver of its attempt holds every name")
    func journalResidueHolds() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        twoProfiles(rig)
        let b = try await startOther(rig, includes: ["203.0.113.128/25"])
        let left = LeaseJournalSnapshot.Resolver(token: String(repeating: "a1", count: 16), digest: String(repeating: "0f", count: 32), phase: .published)
        #expect(rig.fixture.coordinator.updateDNSRecords(leaseID: b.leaseID, attemptID: attempt(2), resolvers: [left], guards: nil))
        let a = try await startSecond(rig)
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.dnsHold == .namesHeld)
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0)
        #expect(rig.fixture.coordinator.updateDNSRecords(leaseID: b.leaseID, attemptID: attempt(2), resolvers: nil, guards: nil))
    }

    @Test("a store loss ends a pilot publication: cleaned up, shown as failed, never added again")
    func pilotStoreLoss() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        rig.store.restartConfigd()
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed })
        // The guards go with the restart that proves the entry gone.
        #expect(await eventually { rig.table.rows.isEmpty })
        #expect(rig.store.keys.isEmpty && rig.status(lease)?.engineState == .up)
        #expect(rig.sessions.value.reduce(0) { $0 + $1.adds } == 1)
    }

    @Test("a live lookup that disagrees with the route dump about the partner: no pin, and no proposal", arguments: [true, false])
    func partnerLookupDisagrees(granted: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant(uid: granted ? 501 : nil)
        let routes = rig.fixture.harness.routes
        routes.selections[.init(prefix: partnerHost.prefix, scope: nil)] = RouteTableDouble.row(for: defaultRoute)
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsHold == .neighbourNotRouted)
        #expect(!routes.operations.contains(.add(partnerHost)) && rig.serverHostAdds == 0 && rig.table.installs == 0 && rig.store.keys.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: rig.fixture.sandbox.root + "/dns-pilot/" + DNSPilotProposal.fileName(for: profileA.rawValue)))
    }

    @Test("while the approval command holds the directory the helper leaves the reviewed proposal alone, without waiting")
    func proposalNeverRacesTheWriter() async throws {
        let rig = try DNSFixture()
        try rig.grant(uid: nil)
        let folder = rig.fixture.sandbox.root + "/dns-pilot", path = folder + "/" + DNSPilotProposal.fileName(for: profileA.rawValue)
        let reviewed = Data("reviewed".utf8)
        try reviewed.write(to: URL(fileURLWithPath: path))
        let fd = open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.network?.dnsHold == .notApproved)
        #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == reviewed)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder).count == 1)
        // Unlocked, not only closed: a child another test starts may hold a copy.
        #expect(flock(fd, LOCK_UN) == 0)
        close(fd)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        let subject = try #require(DNSPilotSubject(
            profileID: profileA, endpoint: try VPNEndpoint(host: "vpn.example.com", port: 443),
            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
            servers: [address("198.51.100.53")], domains: [DNSDomain(rawValue: "corp.test")!]))
        let proposal = try #require(DNSPilotProposal(uid: 501, proposedAt: DNSFixture.wall, subject: subject))
        #expect(rig.fixture.coordinator.proposePilot(proposal))
        #expect(DNSPilotProposal.parse(try Data(contentsOf: URL(fileURLWithPath: path))) == proposal)
    }

    enum EarlierRequest: CaseIterable { case ownOfMoreNames, otherUser, unreadable, held }

    @Test("a connection whose names are all approved removes the user's earlier request, and nothing else", arguments: EarlierRequest.allCases)
    func coveredRequestIsRemoved(earlier: EarlierRequest) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let folder = rig.fixture.sandbox.root + "/dns-pilot", path = folder + "/" + DNSPilotProposal.fileName(for: profileA.rawValue)
        // Asked for while the profile still had one more name.
        let subject = try #require(DNSPilotSubject(
            profileID: profileA, endpoint: try VPNEndpoint(host: "vpn.example.com", port: 443),
            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
            servers: [address("198.51.100.53")], domains: [DNSDomain(rawValue: "corp.test")!], profileDomains: [DNSDomain(rawValue: "extra.test")!]))
        let request = try #require(DNSPilotProposal(uid: earlier == .otherUser ? 502 : 501, proposedAt: DNSFixture.wall - 5, subject: subject))
        let bytes = earlier == .unreadable ? Data("{".utf8) : try request.encoded()
        #expect(FileManager.default.createFile(atPath: path, contents: bytes) && chmod(path, 0o600) == 0)
        // The administrator's command may be reading it.
        let fd = open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        defer { close(fd) }
        if earlier == .held { #expect(flock(fd, LOCK_EX | LOCK_NB) == 0) }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(flock(fd, LOCK_UN) == 0)
        #expect((try? Data(contentsOf: URL(fileURLWithPath: path))) == (earlier == .ownOfMoreNames ? nil : bytes))
        #expect(FileManager.default.fileExists(atPath: folder + "/grant.json"))
    }

    @Test("a grant file that cannot be trusted is not answered with a proposal", arguments: [true, false])
    func refusedGrantNoProposal(wrongMode: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant(uid: 502)
        let path = rig.fixture.sandbox.root + "/dns-pilot/grant.json"
        if !wrongMode { try Data("{".utf8).write(to: URL(fileURLWithPath: path)) }
        #expect(chmod(path, wrongMode ? 0o644 : 0o600) == 0)
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsHold == .approvalUnreadable)
        #expect(try FileManager.default.contentsOfDirectory(atPath: rig.fixture.sandbox.root + "/dns-pilot") == ["grant.json"])
        #expect(rig.store.keys.isEmpty && rig.table.installs == 0)
    }

    @Test("two pilot profiles whose domains compete: the later one is held, the first untouched; unrelated names publish both", arguments: [
        ("lab.test", "a.lab.test", false), ("a.lab.test", "lab.test", false), ("lab.test", "lab.test", false),
        ("lab.test", "mylab.test", true),
    ])
    func pilotDomainOverlap(first: String, second: String, publishes: Bool) async throws {
        let rig = try DNSFixture(alsoRendered: [first], renderedForSecond: publishes ? [second] : [])
        try rig.grant(domains: [first], second: (["203.0.113.153"], [second]))
        twoProfiles(rig)
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: [first]))
        #expect(rig.store.keys.count == 1)
        let kept = rig.store.keys
        let b = try await startOtherWithDNS(rig, launch: 1, domain: second)
        #expect(await eventually { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState == .up })
        #expect(rig.store.keys.count == (publishes ? 2 : 1) && Set(kept).isSubset(of: Set(rig.store.keys)))
        if !publishes { #expect(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network?.dnsHold == .namesHeld) }
        #expect(rig.status(a)?.engineState == .up)
    }

    @Test("a name both VPNs want stays with the first; the later one publishes its other names, and keeps only those from others")
    func pilotSameName() async throws {
        let rig = try DNSFixture(renderedForSecond: ["lab.test"])
        try rig.grant(second: (["203.0.113.153"], ["corp.test", "lab.test"]))
        twoProfiles(rig)
        let onlyA = try routedMetadata(includes: ["198.51.100.0/25"], split: ["corp.test"])
        let (a, _) = try await startSlice(rig.fixture, metadata: onlyA)
        let first = try #require(rig.store.keys.first)
        let b = try await startOtherWithDNS(rig, launch: 1, domain: "corp.test", also: ["lab.test"])
        func later() -> EngineNetworkReport? { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network }
        #expect(rig.store.keys.count == 2 && later()?.dnsHold == nil)
        let second = try #require(rig.store.keys.first { $0 != first })
        let rest = try ResolverEntry(servers: [address("203.0.113.153")], matchDomains: [DNSDomain(rawValue: "lab.test")!], interfaceName: nil)
        #expect(rig.store.value(second) == .entry(rest))

        // B's approval has the name, but B does not publish it: once A is off
        // it is free, and A gets it again.
        _ = a.capabilityBytes.withUnsafeBytes {
            rig.fixture.supervisor.stop(profileID: profileA, leaseID: a.leaseID, attemptID: attempt(1), capability: $0)
        }
        #expect(await eventually { rig.status(a)?.engineState == .exited && rig.store.keys == [second] })
        guard case .success = rig.fixture.supervisor.start(try startRequest(a, profile: profileA, attempt: attempt(3)),
                                                           connection: rig.fixture.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await rig.fixture.launchedRunner(2))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(onlyA))
        #expect(await eventually { sliceStatus(rig.fixture, a, attempt: 3)?.engineState == .up })
        #expect(rig.store.keys.count == 2 && sliceStatus(rig.fixture, a, attempt: 3)?.network?.dnsHold == nil)
    }

    @Test("a name above, below or the same as the first VPN's is left out of the later one and named; its other names go in", arguments: [
        ("lab.test", ["a.lab.test"]), ("a.lab.test", ["lab.test"]), ("lab.test", ["lab.test"]),
        ("lab.test", ["lab.test", "a.lab.test", "b.a.lab.test"]), ("b.a.lab.test", ["lab.test", "a.lab.test"]),
    ])
    func pilotNestedNames(first: String, leftOut: [String]) async throws {
        // One that only ends with the same letters, and one beside the first VPN's name under the same one, do not compete.
        let others = ["mylab.test", "c.lab.test"].filter { $0 != "c.lab.test" || first == "a.lab.test" }
        let rig = try DNSFixture(alsoRendered: [first], renderedForSecond: others)
        try rig.grant(domains: [first], second: (["203.0.113.153"], leftOut + others))
        twoProfiles(rig)
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: [first]))
        // In use before the later one connects. On a busy Mac that one can otherwise be ready first.
        #expect(await eventually { rig.status(a)?.network?.dns == .configured })
        let kept = try #require(rig.store.keys.first), entry = rig.store.value(kept)
        let b = try await startOtherWithDNS(rig, launch: 1, domain: leftOut[0], also: Array(leftOut.dropFirst()) + others)
        func later() -> EngineNetworkReport? { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network }
        #expect(await eventually { later()?.dns == .configured })
        let report = try #require(later())
        #expect(report.dnsHold == nil && report.dnsPlan?.matchDomainCount == others.count)
        #expect(Set(report.dnsSkippedDomains.map(\.domain.rawValue)) == Set(leftOut))
        #expect(report.dnsSkippedDomains.allSatisfy { $0.reason == .heldByOtherVPN })
        let own = try #require(rig.store.keys.first { $0 != kept })
        let rest = try ResolverEntry(servers: [address("203.0.113.153")], matchDomains: others.map { DNSDomain(rawValue: $0)! }, interfaceName: nil)
        #expect(rig.store.keys.count == 2 && rig.store.value(own) == .entry(rest))
        #expect(rig.store.value(kept) == entry && rig.status(a)?.network?.dns == .configured)
    }

    @Test("a left-out name does not come back when the first VPN ends, only with the next connection")
    func nestedNameComesWithTheNextConnection() async throws {
        let rig = try DNSFixture(alsoRendered: ["a.lab.test"], renderedForSecond: ["lab.test", "other.test"])
        try rig.grant(domains: ["a.lab.test"], second: (["203.0.113.153"], ["lab.test", "other.test"]))
        twoProfiles(rig)
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: ["a.lab.test"]))
        let first = try #require(rig.store.keys.first)
        let b = try await startOtherWithDNS(rig, launch: 1, domain: "lab.test", also: ["other.test"])
        func later(_ n: Int) -> EngineNetworkReport? { sliceStatus(rig.fixture, b, profile: profileB, attempt: n)?.network }
        #expect(await eventually { later(2)?.dns == .configured })
        let own = try #require(rig.store.keys.first { $0 != first }), entry = rig.store.value(own)
        _ = rig.fixture.stop(a, profileA, attempt(1))
        #expect(await eventually { rig.status(a)?.engineState == .exited && rig.store.keys == [own] })
        // Two whole checks: with the first VPN gone, only B reads its key. The second read comes after the first check has ended.
        for check in 1...2 {
            let before = rig.store.reads
            rig.clockOffset.set((DNSDriver.revalidationInterval + .seconds(1)) * check)
            #expect(await eventually { rig.store.reads > before }, "check \(check)")
        }
        #expect(later(2)?.dns == .configured && rig.store.keys == [own])
        #expect(rig.store.value(own) == entry && later(2)?.dnsSkippedDomains.map(\.domain.rawValue) == ["lab.test"])

        let metadata = try #require(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.metadata)
        _ = rig.fixture.stop(b, profileB, attempt(2))
        #expect(await eventually { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState == .exited && rig.store.keys.isEmpty })
        guard case .success = rig.fixture.supervisor.start(try startRequest(b, profile: profileB, attempt: attempt(3), gateway: address("192.0.2.77")),
                                                           connection: rig.fixture.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await rig.fixture.launchedRunner(2))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(metadata))
        #expect(await eventually { later(3)?.dns == .configured })
        #expect(later(3)?.dnsPlan?.matchDomainCount == 2 && later(3)?.dnsSkippedDomains.isEmpty == true)
    }

    @Test("search names that are not used come and go at a reconnect: the names in use stay, and no new connection is asked for", arguments: [false, true])
    func unusedNamesAtAReconnect(gains: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let without = pushed, with = try routedMetadata(overflow: .searchDomains, split: without.splitDNSDomains.map(\.rawValue), defaultDomain: without.defaultDomain?.rawValue)
        let (before, after) = gains ? (without, with) : (with, without)
        let (lease, runner) = try await startSlice(rig.fixture, metadata: before)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let key = try #require(rig.store.keys.first), entry = rig.store.value(key)
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        runner.push(.metadata(after))
        #expect(await eventually { rig.status(lease)?.metadata == after && rig.status(lease)?.engineState == .up })
        for check in 1...2 {
            let before = rig.store.reads
            rig.clockOffset.set((DNSDriver.revalidationInterval + .seconds(1)) * check)
            #expect(await eventually { rig.store.reads > before }, "check \(check)")
        }
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.store.keys == [key] && rig.store.value(key) == entry && rig.status(lease)?.network?.dnsChangedSinceConnect == false)
        // Another first name still ends them.
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        runner.push(.metadata(try routedMetadata(split: ["lab.test"])))
        #expect(await eventually { rig.store.keys.isEmpty && rig.status(lease)?.network?.dnsChangedSinceConnect == true })
    }

    @Test("every approved name is held, and a new one of the profile waits: held, and the new name can be approved")
    func heldNamesStillProposed() async throws {
        let rig = try DNSFixture()
        try rig.grant(second: (["203.0.113.153"], ["corp.test"]))
        twoProfiles(rig)
        _ = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: ["corp.test"]))
        let b = try await startOtherWithDNS(rig, launch: 1, domain: "corp.test", names: ["lab.test"])
        #expect(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network?.dnsHold == .namesHeld && rig.store.keys.count == 1)
        let path = rig.fixture.sandbox.root + "/dns-pilot/" + DNSPilotProposal.fileName(for: profileB.rawValue)
        let proposal = try #require(DNSPilotProposal.parse(try Data(contentsOf: URL(fileURLWithPath: path))))
        #expect(proposal.subject.domains.map(\.rawValue) == ["corp.test"] && proposal.subject.profileDomains.map(\.rawValue) == ["lab.test"])
    }

    @Test("a VPN that is off but whose entry is not proven gone keeps its name")
    func pendingCleanupHoldsName() async throws {
        let rig = try DNSFixture()
        try rig.grant(second: (["203.0.113.153"], ["corp.test", "lab.test"]))
        twoProfiles(rig)
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: ["corp.test"]))
        let first = try #require(rig.store.keys.first)
        let b = try await startOtherWithDNS(rig, launch: 1, domain: "corp.test", also: ["lab.test"]) {
            // Another program changes A's entry, so the helper may not remove it.
            rig.store.foreignUpdate(first, to: .unreadable)
            _ = a.capabilityBytes.withUnsafeBytes {
                rig.fixture.supervisor.stop(profileID: profileA, leaseID: a.leaseID, attemptID: attempt(1), capability: $0)
            }
            #expect(await eventually { rig.status(a)?.engineState == .exited })
            #expect(rig.store.keys == [first])
        }
        #expect(rig.store.keys.contains(first) && rig.store.keys.count == 2)
        let second = try #require(rig.store.keys.first { $0 != first })
        let rest = try ResolverEntry(servers: [address("203.0.113.153")], matchDomains: [DNSDomain(rawValue: "lab.test")!], interfaceName: nil)
        #expect(rig.store.value(second) == .entry(rest))
        #expect(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState == .up)
    }

    @Test("one reason per name: a published name is not listed, one with two reasons only once")
    func oneReasonPerName() throws {
        let names = (0..<32).map { DNSDomain(rawValue: "p\($0).test")! }, own = (10..<42).map { DNSDomain(rawValue: "u\($0).test")! }
        let metadata = try routedMetadata(split: names.map(\.rawValue), defaultDomain: "corp.test")
        let routes = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                                         dnsServersNotApplied: 0, dnsDomainsNotApplied: 0)
        let applied = RouteSliceApplier.Report(plan: routes, installed: [], foreignRoutes: [])
        // 33 of the gateway and 32 of the user are one too many for the plan.
        let over = try #require(RouteSliceDNSPlan.domains(metadata, added: own).skipped.first)
        #expect(over.reason == .tooMany)
        for (held, published, reasons) in [([over.domain], [DNSDomain](), [EngineNetworkReport.DNSDomainSkipReason.heldByOtherVPN]), ([], [over.domain], []),
                                           ([], [], [.tooMany])] {
            let report = try #require(EngineSupervisor.networkReport(applied, failure: nil, metadata: metadata, retained: 0, addedDomains: own,
                                                                     heldDomains: held, publishedDomains: published))
            #expect(report.dnsSkippedDomains.map(\.reason) == reasons)
        }
    }

    @Test("a full list still names everything that this connection asked for; only names that the approval alone has are cut off")
    func askedNamesAreListedFirst() throws {
        func names(_ count: Int, _ label: String) -> [DNSDomain] { (0..<count).map { DNSDomain(rawValue: "\(label)\($0).test")! } }
        let limit = EngineNetworkReport.maximumDNSDomains
        let gateway = names(4, "g"), held = names(8, "h"), waiting = names(8, "w"), removed = names(limit, "r")
        let metadata = try routedMetadata(split: gateway.map(\.rawValue))
        let routes = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                                         dnsServersNotApplied: 0, dnsDomainsNotApplied: 0)
        let report = try #require(EngineSupervisor.networkReport(
            RouteSliceApplier.Report(plan: routes, installed: [], foreignRoutes: []), failure: nil, metadata: metadata, retained: 0,
            addedDomains: held + waiting, unapprovedDomains: waiting, heldDomains: removed + gateway + held))
        let listed = report.dnsSkippedDomains.map(\.domain)
        #expect(listed.count == limit && listed.first == waiting.first)
        #expect(Set(gateway + held + waiting).isSubset(of: listed))
        #expect(listed.last.map(removed.contains) == true)
    }

    @Test("one name that waits is listed first, then what the gateway sent, then what only the approval has, also when the list is longer than the wire allows")
    func heldNamesReported() throws {
        let metadata = try routedMetadata(split: ["corp.test", "printer.local"])
        func names(_ count: Int, _ label: String) -> [DNSDomain] { (0..<count).map { DNSDomain(rawValue: "\(label)\($0).test")! } }
        let routes = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                                         dnsServersNotApplied: 0, dnsDomainsNotApplied: 0)
        let applied = RouteSliceApplier.Report(plan: routes, installed: [], foreignRoutes: [])
        for (held, waiting) in [(1, 1), (64, 32)] {
            let report = try #require(EngineSupervisor.networkReport(applied, failure: nil, metadata: metadata, retained: 0,
                                                                     unapprovedDomains: names(waiting, "w"), heldDomains: names(held, "h")))
            #expect(report.dnsSkippedDomains.first?.reason == .notApproved)
            #expect(report.dnsSkippedDomains.dropFirst().first?.domain.rawValue == "printer.local")
            #expect(report.dnsSkippedDomains.dropFirst(2).prefix(held).allSatisfy { $0.reason == .heldByOtherVPN })
            #expect(report.dnsSkippedDomains.count == min(held + 1 + waiting, EngineNetworkReport.maximumDNSDomains))
        }
    }

    @Test("a takeover keeps the host routes of the DNS server and its neighbour, adds the freed prefix, and DNS stays configured")
    func takeoverKeepsHostRoute() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        twoProfiles(rig)
        let b = try await startOther(rig, includes: ["203.0.113.0/24"])
        let a = try await startSecond(rig)
        #expect(await eventually { rig.status(a)?.network?.dns == .configured })
        let routes = rig.fixture.harness.routes, network = rig.fixture.supervisor.network
        #expect(rig.status(a)?.network?.installedRouteCount == 3)
        let hosts = network.snapshot.view.tunnelRoutes.filter(\.dnsServer)
        #expect(hosts.allSatisfy { $0.owner == a.leaseID && routes.rows.contains(RouteTableDouble.row(for: $0.route)) })
        #expect(hosts.map(\.route.prefix) == [serverHost.prefix, partnerHost.prefix])
        _ = rig.fixture.stop(b, profileB, attempt(2))
        #expect(await eventually { rig.status(a)?.network?.installedRouteCount == 4 })
        #expect(rig.status(a)?.network?.failure == nil && rig.status(a)?.network?.skipped == [])
        #expect(rig.status(a)?.network?.dns == .configured && hosts.allSatisfy { routes.rows.contains(RouteTableDouble.row(for: $0.route)) })
        let kept = network.snapshot.view.tunnelRoutes.filter { $0.owner == a.leaseID }
        #expect(kept.count == 4 && kept.filter(\.dnsServer) == hosts)
        _ = rig.fixture.stop(a, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(a)) == .some(nil) })
        #expect(routes.rows == [RouteTableDouble.row(for: defaultRoute)] && network.snapshot.view == .empty)
    }

    @Test("another lease already holds the server's exact key: DNS failed, its route is neither adopted nor removed")
    func serverKeyHeldByAnotherLease() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        twoProfiles(rig)
        let b = try await startOther(rig, includes: ["198.51.100.53/32"])
        let network = rig.fixture.supervisor.network, routes = rig.fixture.harness.routes
        let theirs = try #require(network.snapshot.view.tunnelRoutes.first { $0.route.prefix == serverHost.prefix })
        let a = try await startSecond(rig)
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.dns == .failed)
        #expect(theirs.owner == b.leaseID && routes.rows.filter { $0.prefix == serverHost.prefix } == [RouteTableDouble.row(for: theirs.route)])
        let writes = routes.operations.filter {
            switch $0 {
            case .add(let request), .delete(let request): request.prefix == serverHost.prefix && request != theirs.route
            default: false
            }
        }
        #expect(writes.isEmpty && rig.table.installs == 0 && rig.store.keys.isEmpty)
    }

    @Test("a stop during the apply refuses up after DNS was added: the unlaunched driver hands its cleanup to teardown")
    func stoppedBeforeUp() async throws {
        let rig = try DNSFixture()
        try rig.approve()
        let lease = try rig.fixture.lease(profileA, 1)
        let supervisor = rig.fixture.supervisor, leaseID = lease.leaseID, bytes = lease.capabilityBytes
        // The stop lands right after the add, inside the apply section.
        rig.onSession = { session in
            session.onAdd = {
                _ = bytes.withUnsafeBytes { supervisor.stop(profileID: profileA, leaseID: leaseID, attemptID: attempt(1), capability: $0) }
            }
        }
        guard case .success = supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                               connection: rig.fixture.connection, routeSlice: true) else { Issue.record("refused"); return }
        let runner = try #require(await rig.fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(pushed))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.table.installs == 1 && rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        #expect(try rig.fixture.journalEngine(lease) == nil)
    }

    @Test("a driver blocked in a poll at teardown keeps every record; once it exits it cleans up and clears the attempt")
    func fencedTeardown() async throws {
        let rig = try DNSFixture(body: { dir in "echo $$ > '\(dir)/pid'\nexec /bin/sleep 120" }, reapTimeout: .milliseconds(500))
        // The reader keeps the real time, so on a busy Mac its limit does not
        // come before the test kills the child.
        rig.clockOffset.set(.seconds(3_600))
        try rig.approve()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let pidPath = rig.directory.appendingPathComponent("pid").path
        #expect(await eventually { FileManager.default.fileExists(atPath: pidPath) })
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        // Fenced: the resolver, its guard and the journal record all stay.
        #expect(rig.store.keys.count == 1 && rig.table.rows.count == 1)
        #expect(try rig.fixture.journalEngine(lease)?.network?.resolvers?.count == 1)
        let staging = rig.fixture.harness.staging
        #expect(staging.heldGenerations == 1)
        // A competing recovery (a lease removal) refuses while the fenced driver can act.
        let removal = send(rig.fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
        #expect(errorCode(removal) == .internalFailure)
        try await Task.sleep(for: .milliseconds(200))
        #expect(rig.store.keys.count == 1 && rig.table.rows.count == 1 && staging.heldGenerations == 1)
        #expect(try rig.fixture.journalEngine(lease)?.network?.resolvers?.count == 1)
        let supervisor = rig.fixture.supervisor, idleDuringRelease = Locked<[Bool]>([])
        #expect(!supervisor.isIdle)
        // Asked from inside the release, which also shows that no lock is held.
        staging.onRelease.set { idleDuringRelease.update { $0.append(supervisor.isIdle) } }
        let text = try String(contentsOfFile: pidPath, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let pid = try #require(pid_t(text))
        #expect(kill(pid, SIGKILL) == 0)
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        // The staged runner is released once, by whichever path cleared the record.
        #expect(await eventually { staging.heldGenerations == 0 })
        #expect(await eventually { supervisor.isIdle })
        try await Task.sleep(for: .milliseconds(200))
        #expect(staging.heldGenerations == 0)
        #expect(idleDuringRelease.value == [false])
    }
}

@Suite("Route slice: the user's approval in the app, through the supervisor")
struct RouteSliceDNSApprovalTests {
    private let pushed: EngineNetworkMetadata

    init() throws { pushed = try routedMetadata(split: ["corp.test"]) }

    private func value<T>(_ answer: EngineServiceAnswer<T>) -> T? { if case .success(let value) = answer { value } else { nil } }

    private func approve(_ rig: DNSFixture, _ lease: CreatedLease, _ digest: DNSProposalDigest, attempt n: Int = 1,
                         connection: EngineConnectionToken = fixtureConnection) -> DNSApproveResult? {
        lease.capabilityBytes.withUnsafeBytes {
            value(rig.fixture.supervisor.approveDNS(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(n), digest: digest,
                                                    capability: $0, connection: connection))
        }
    }

    private func approval(_ rig: DNSFixture, connection: EngineConnectionToken = fixtureConnection) -> DNSApprovalResult? {
        value(rig.fixture.supervisor.dnsApproval(profileID: profileA, connection: connection))
    }

    private func withdraw(_ rig: DNSFixture) -> DNSWithdrawResult? {
        value(rig.fixture.supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection))
    }

    /// Ends the first connection and brings up the next one.
    private func connectAgain(_ rig: DNSFixture, _ lease: CreatedLease, attempt n: Int, launch: Int, names: [String] = [],
                              host: String = "vpn.example.com", allHosts: [String]? = nil, pushed: EngineNetworkMetadata? = nil) async throws {
        _ = lease.capabilityBytes.withUnsafeBytes {
            rig.fixture.supervisor.stop(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(n - 1), capability: $0)
        }
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: n - 1)?.engineState == .exited })
        // As the kernel does when the interface goes; the next one has the same index here.
        rig.fixture.harness.routes.purge(interfaceIndex: otherNet.interfaceIndex)
        let answer = rig.fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(n), names: names, host: host, allHosts: allHosts),
                                                  connection: rig.fixture.connection, routeSlice: true)
        guard case .success = answer else {
            Issue.record("attempt \(n) was refused: \(answer)")
            throw LeaseTestError.unexpectedBody
        }
        let runner = try #require(await rig.fixture.launchedRunner(launch))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(pushed ?? self.pushed))
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: n)?.engineState == .up })
    }

    private let both = ["vpn.example.com", "backup.example.com"]

    @Test("one yes holds at every server of the profile; other names there ask once more, and both answers stay")
    func severalServers() async throws {
        let rig = try DNSFixture(alsoRendered: ["lab.test"]), lab = try routedMetadata(split: ["lab.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        // The first connection named only its own server: its yes is for that one.
        #expect(approval(rig)?.proposal?.reason == .first)
        #expect(approve(rig, lease, try #require(rig.status(lease)?.network?.dnsProposal)) == .starting)
        try await connectAgain(rig, lease, attempt: 2, launch: 1, host: "backup.example.com", allHosts: both)
        let more = try #require(approval(rig)?.proposal)
        #expect(more.reason == .gateways && more.gateways.endpoints.map(\.host) == both && rig.store.keys.isEmpty)
        #expect(approval(rig)?.approvals.map(\.isCurrent) == [false])
        #expect(approve(rig, lease, more.digest, attempt: 2) == .starting)
        #expect(approval(rig)?.approvals.map(\.gateways) == [more.gateways] && approval(rig)?.approvals.map(\.isCurrent) == [true])
        // The other server, the same names: nothing is asked.
        try await connectAgain(rig, lease, attempt: 3, launch: 2, allHosts: both)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 3)?.network?.dns == .configured } && approval(rig)?.proposal == nil)
        // Other names at the second server: asked once, and both stay.
        try await connectAgain(rig, lease, attempt: 4, launch: 3, host: "backup.example.com", allHosts: both, pushed: lab)
        let other = try #require(approval(rig)?.proposal)
        #expect(other.reason == .settings && approve(rig, lease, other.digest, attempt: 4) == .starting)
        #expect(approval(rig)?.approvals.map { $0.names.gatewayDomains.map(\.rawValue) } == [["lab.test"], ["corp.test"]])
        try await connectAgain(rig, lease, attempt: 5, launch: 4, allHosts: both)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 5)?.network?.dns == .configured } && approval(rig)?.proposal == nil)
        #expect(approval(rig)?.approvals.map(\.isCurrent) == [false, true])
    }

    /// Starts an OpenVPN attempt and brings its runner up with `pushed`.
    private func connectOpenVPN(_ rig: DNSFixture, _ lease: CreatedLease, attempt n: Int, launch: Int, host: String = "vpn.example.com", port: Int = 1_194,
                                rules: String = "0a", isListed: Bool = true) async throws {
        _ = try await startOpenVPNSlice(rig.fixture, lease, metadata: pushed, attempt: n, launch: launch, host: host, port: port, rules: rules, isListed: isListed)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: n)?.engineState == .up })
    }

    /// What the user has approved, as another app of the user is told that
    /// offers these versions.
    private func asked(_ rig: DNSFixture, by versions: [UInt16], selected: UInt16) throws -> DNSApprovalResult {
        let router = HelperRequestRouter(
            healthProvider: FoundationHealthProvider(), coordinator: rig.fixture.coordinator, engineSupervisor: rig.fixture.supervisor,
            clientUID: fixtureConnection.uid,
            protocolVersions: [1, 2, PrivilegedIPCWireContract.routeSliceProtocolVersion, PrivilegedIPCWireContract.openVPNProtocolVersion])
        func reply(_ operation: String, _ payload: String, _ version: UInt16) throws -> JSONValue {
            let frame = "{\"operation\":\"\(operation)\",\"payload\":\(payload),\"protocolVersion\":\(version),\"requestID\":\"\(RequestID().rawValue)\",\"wireEnvelopeVersion\":1}"
            guard case .success(let value) = try WireEnvelopeCodec.decodeResponseFrame(#require(router.handle(Data(frame.utf8)).0)).body else { throw LeaseTestError.unexpectedBody }
            return value
        }
        let list = versions.map(String.init).joined(separator: ",")
        let negotiated = try ResultPayloadDecoders.decodeNegotiate(reply("negotiate", "{\"supportedProtocolVersions\":[\(list)]}", 0))
        #expect(negotiated.selectedProtocolVersion == selected)
        return try ResultPayloadDecoders.decodeDNSApproval(reply("dns.approval", "{\"profileID\":\"\(profileA.rawValue)\"}", selected))
    }

    @Test("an OpenVPN profile's names wait for a yes in the app, which holds at each of its servers until its certificate rules change")
    func openVPN() async throws {
        let rig = try DNSFixture()
        // The administrator's folder is there: no proposal for it is written.
        try rig.grant(uid: nil)
        let lease = try rig.fixture.lease(profileA, 1)
        try await connectOpenVPN(rig, lease, attempt: 1, launch: 0)
        #expect(sliceStatus(rig.fixture, lease)?.network?.dnsHold == .notApproved && rig.store.keys.isEmpty && rig.table.installs == 0)
        #expect(try FileManager.default.contentsOfDirectory(atPath: rig.fixture.sandbox.root + "/dns-pilot").isEmpty)
        let first = try #require(approval(rig)?.proposal)
        #expect(first.reason == .first && first.gateways.endpoints.map(\.host) == both)
        #expect(first.gateways.keys.map(\.rawValue) == [OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)])
        #expect(approve(rig, lease, first.digest) == .starting)
        #expect(await eventually { sliceStatus(rig.fixture, lease)?.network?.dnsLastStart == .init(digest: first.digest, end: .configured) })
        try await connectOpenVPN(rig, lease, attempt: 2, launch: 1, host: "backup.example.com")
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns == .configured } && approval(rig)?.proposal == nil)
        // An app without OpenVPN cannot read that yes, so it is not told of it.
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion, openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
        #expect(try asked(rig, by: [slice, openVPN], selected: openVPN).approvals.map(\.gateways) == [first.gateways])
        #expect(try asked(rig, by: [slice], selected: slice) == DNSApprovalResult(approvals: [], proposal: nil))
        // A new file with other rules: the yes is gone, and the names wait.
        try await connectOpenVPN(rig, lease, attempt: 3, launch: 2, rules: "0b")
        let again = try #require(approval(rig)?.proposal)
        #expect(again.gateways.keys != first.gateways.keys && approval(rig)?.approvals.isEmpty == true)
        #expect(sliceStatus(rig.fixture, lease, attempt: 3)?.network?.dns != .configured && rig.store.keys.isEmpty)
    }

    @Test("an OpenVPN profile without the server's names has no DNS, though the user has approved them")
    func openVPNWithoutTheNames() async throws {
        let rig = try DNSFixture()
        let lease = try rig.fixture.lease(profileA, 1)
        try await connectOpenVPN(rig, lease, attempt: 1, launch: 0)
        let first = try #require(approval(rig)?.proposal)
        #expect(approve(rig, lease, first.digest) == .starting)
        for (n, usesNames) in [(2, true), (3, false), (4, true)] {
            _ = try await startOpenVPNSlice(rig.fixture, lease, metadata: pushed, attempt: n, launch: n - 1, usesNames: usesNames)
            let wanted: EngineNetworkReport.DNSState = usesNames ? .configured : .notApplied
            #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: n)?.network?.dns == wanted })
            #expect(sliceStatus(rig.fixture, lease, attempt: n)?.engineState == .up && rig.store.keys.isEmpty == !usesNames)
        }
    }

    /// The same profile, server, port, DNS servers and names, and no list of
    /// the profile: nothing but the kind of the check keeps the two apart, and
    /// the earlier yes is still there.
    @Test("a yes for one kind of VPN says nothing about the other kind at the same server and port", arguments: [true, false])
    func otherKindOfProfile(openVPNIsFirst: Bool) async throws {
        let rig = try DNSFixture()
        let lease = try rig.fixture.lease(profileA, 1)
        if openVPNIsFirst {
            try await connectOpenVPN(rig, lease, attempt: 1, launch: 0, port: 443, isListed: false)
        } else {
            guard case .success = rig.fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1), allHosts: []),
                                                               connection: rig.fixture.connection, routeSlice: true) else { throw LeaseTestError.unexpectedBody }
            let runner = try #require(await rig.fixture.launchedRunner())
            _ = await eventually { runner.sentCommands.contains("tunnelStart") }
            runner.push(.tlsConnected)
            runner.push(.up(pushed))
            #expect(await eventually { sliceStatus(rig.fixture, lease)?.engineState == .up })
        }
        let first = try #require(approval(rig)?.proposal)
        #expect(approve(rig, lease, first.digest) == .starting)
        if openVPNIsFirst {
            try await connectAgain(rig, lease, attempt: 2, launch: 1, allHosts: [])
        } else {
            try await connectOpenVPN(rig, lease, attempt: 2, launch: 1, port: 443, isListed: false)
        }
        let second = try #require(approval(rig)?.proposal)
        #expect(second.names == first.names && second.gateways.endpoints == first.gateways.endpoints && second.gateways.keys != first.gateways.keys)
        #expect(second.gateways.keys.map(\.isPin) == [openVPNIsFirst])
        #expect(approval(rig)?.approvals.map(\.gateways) == [first.gateways] && approval(rig)?.approvals.map(\.isCurrent) == [false])
        #expect(sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns != .configured && rig.store.keys.isEmpty)
    }

    @Test("an administrator's grant that cannot be read keeps no OpenVPN profile from being asked for, only the user's own record does")
    func openVPNAndTheGrant() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        try Data("{".utf8).write(to: URL(fileURLWithPath: rig.fixture.sandbox.root + "/dns-pilot/grant.json"))
        let lease = try rig.fixture.lease(profileA, 1)
        try await connectOpenVPN(rig, lease, attempt: 1, launch: 0)
        #expect(sliceStatus(rig.fixture, lease)?.network?.dnsHold == .notApproved)
        let waiting = try #require(approval(rig)?.proposal?.digest)
        #expect(approve(rig, lease, waiting) == .starting)
        #expect(await eventually { sliceStatus(rig.fixture, lease)?.network?.dnsLastStart == .init(digest: waiting, end: .configured) })
        try await connectOpenVPN(rig, lease, attempt: 2, launch: 1)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns == .configured })
        let digest = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)))
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        let broken = DNSApprovals(grant: .invalid(.malformed)), own = DNSApprovals(user: .unreadable, grant: .absent)
        #expect(broken.applying(to: .openVPNTrust(digest)).approvable && !broken.applying(to: .pin(pin)).approvable)
        #expect(!own.applying(to: .openVPNTrust(digest)).approvable && !own.applying(to: .pin(pin)).approvable)
    }

    @Test("a connection on a port that the profile does not list is asked for alone, with the key it showed")
    func unlistedPort() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        try await connectAgain(rig, lease, attempt: 2, launch: 1, host: "vpn.example.com:4443", allHosts: both)
        let waiting = try #require(approval(rig)?.proposal)
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        #expect(waiting.gateways == ProfileGateways(endpoints: [try VPNEndpoint(host: "vpn.example.com", port: 4443)], keys: [pin]))
        #expect(approve(rig, lease, waiting.digest, attempt: 2) == .starting)
        // It says nothing about the servers that the profile lists; each asks once.
        try await connectAgain(rig, lease, attempt: 3, launch: 2, allHosts: both)
        let listed = try #require(approval(rig)?.proposal)
        #expect(listed.gateways.endpoints.map(\.host) == both && rig.store.keys.isEmpty)
        #expect(approve(rig, lease, listed.digest, attempt: 3) == .starting)
        try await connectAgain(rig, lease, attempt: 4, launch: 3, host: "vpn.example.com:4443", allHosts: both)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 4)?.network?.dns == .configured } && approval(rig)?.proposal == nil)
        try await connectAgain(rig, lease, attempt: 5, launch: 4, allHosts: both)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 5)?.network?.dns == .configured } && approval(rig)?.proposal == nil)
        #expect(approval(rig)?.approvals.map(\.isCurrent) == [true, false])
    }

    @Test("a connection without the profile's list is asked for alone, and takes no approval away")
    func omittedList() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        try await connectAgain(rig, lease, attempt: 2, launch: 1, allHosts: both)
        #expect(approve(rig, lease, try #require(approval(rig)?.proposal?.digest), attempt: 2) == .starting)
        try await connectAgain(rig, lease, attempt: 3, launch: 2, host: "third.example.com", allHosts: [])
        let alone = try #require(approval(rig)?.proposal)
        #expect(alone.gateways.endpoints.map(\.host) == ["third.example.com"])
        #expect(approval(rig)?.approvals.map { $0.gateways.endpoints.map(\.host) } == [both])
        #expect(approve(rig, lease, alone.digest, attempt: 3) == .starting)
        // Both answers stay, whichever server comes next.
        for (n, host) in [(4, "backup.example.com"), (5, "third.example.com")] {
            try await connectAgain(rig, lease, attempt: n, launch: n - 1, host: host, allHosts: [])
            #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: n)?.network?.dns == .configured } && approval(rig)?.proposal == nil)
            #expect(approval(rig)?.approvals.count == 2)
        }
    }

    @Test("a server taken out of the profile loses the yes at the next connect; put back, it asks again")
    func removedServer() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        try await connectAgain(rig, lease, attempt: 2, launch: 1, allHosts: both)
        #expect(approve(rig, lease, try #require(approval(rig)?.proposal?.digest), attempt: 2) == .starting)
        try await connectAgain(rig, lease, attempt: 3, launch: 2, allHosts: ["vpn.example.com"])
        #expect(approval(rig)?.approvals.first?.gateways.endpoints.map(\.host) == ["vpn.example.com"] && approval(rig)?.proposal == nil)
        // A start that is refused says nothing about the profile.
        guard case .failure(.conflict) = rig.fixture.supervisor.start(
            try startRequest(lease, profile: profileA, attempt: attempt(9), host: "backup.example.com", allHosts: ["backup.example.com"]),
            connection: rig.fixture.connection, routeSlice: true) else { Issue.record("a second start was admitted"); return }
        #expect(approval(rig)?.approvals.first?.gateways.endpoints.map(\.host) == ["vpn.example.com"])
        try await connectAgain(rig, lease, attempt: 4, launch: 3, host: "backup.example.com", allHosts: both)
        #expect(approval(rig)?.proposal?.reason == .gateways && rig.store.keys.isEmpty)
        // It cannot be written down: nothing counts in this connection.
        let folder = rig.fixture.sandbox.root + "/dns-approvals"
        #expect(chmod(folder, 0o500) == 0)
        defer { _ = chmod(folder, 0o700) }
        try await connectAgain(rig, lease, attempt: 5, launch: 4, host: "backup.example.com", allHosts: ["backup.example.com"])
        let status = sliceStatus(rig.fixture, lease, attempt: 5)?.network
        #expect(status?.dnsHold == .approvalUnreadable && status?.dnsProposal == nil && rig.store.keys.isEmpty)
    }

    @Test("a Mac without the administrator's folder: asked, approved, published in the same connection and the next, taken back")
    func wholeWay() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try #require(rig.status(lease)?.network?.dnsProposal)
        #expect(rig.status(lease)?.network?.dnsHold == .notApproved && rig.status(lease)?.network?.dnsProposal == digest)
        let waiting = try #require(approval(rig))
        #expect(waiting.approvals.isEmpty && waiting.proposal?.digest == digest && waiting.proposal?.inUse == false)
        #expect(waiting.proposal?.names.servers == [address("198.51.100.53")] && waiting.proposal?.names.gatewayDomains.map(\.rawValue) == ["corp.test"])
        // Another digest, another user, another attempt: nothing is approved.
        let other = try #require(DNSProposalDigest(rawValue: String(repeating: "0", count: 64)))
        #expect(approve(rig, lease, other) == .changed)
        #expect(approve(rig, lease, digest, connection: EngineConnectionToken(uid: 502)) == nil)
        #expect(approve(rig, lease, digest, connection: EngineConnectionToken()) == nil && approve(rig, lease, digest, attempt: 2) == nil)
        #expect(approval(rig)?.approvals.isEmpty == true && approval(rig, connection: EngineConnectionToken(uid: 502))?.proposal == nil)

        #expect(approve(rig, lease, digest) == .starting && approve(rig, lease, digest) == .notWaiting)
        let kept = try #require(approval(rig))
        #expect(kept.approvals.first?.names == waiting.proposal?.names && kept.approvals.first?.expiresAt == nil && kept.proposal == nil)
        #expect(approval(rig, connection: EngineConnectionToken(uid: 502))?.approvals.isEmpty == true)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.status(lease)?.network?.dnsProposal == nil && rig.store.keys.count == 1)

        try await connectAgain(rig, lease, attempt: 2, launch: 1)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns == .configured })
        #expect(sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dnsProposal == nil)
        // It has no end: not after a year either.
        rig.wallOffset.set(365 * 86_400)
        rig.clockOffset.set(DNSDriver.revalidationInterval + .seconds(1))
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns == .configured })

        // The driver removes its entry only inside the network section, so
        // while the test holds that, the entry is still there.
        let answer = rig.fixture.supervisor.network.withSection { _ in withdraw(rig) } ?? nil
        #expect(answer == .cleaningUp)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns == .failed })
        #expect(await eventually { withdraw(rig) == .withdrawn } && approval(rig)?.approvals.isEmpty == true)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && sliceStatus(rig.fixture, lease, attempt: 2)?.engineState == .up)
        // The user changes their mind on the same connection: one more connect, not two.
        let again = try #require(approval(rig)?.proposal)
        #expect(!again.inUse && again.reason == .takenBack && approve(rig, lease, again.digest, attempt: 2) == .nextConnection)
        try await connectAgain(rig, lease, attempt: 3, launch: 2)
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 3)?.network?.dns == .configured })
    }

    @Test("while an administrator's grant covers it the app can ask; the yes outlives the grant without touching what is in place")
    func overGrant() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        let before = try #require(approval(rig)), proposal = try #require(before.proposal)
        #expect(proposal.inUse && before.approvals.first?.approvedAt == nil && before.approvals.first?.expiresAt == UInt64(DNSFixture.wall + 600))
        #expect(approve(rig, lease, proposal.digest) == .nextConnection)
        #expect(unlink(rig.fixture.sandbox.root + "/dns-pilot/grant.json") == 0)
        rig.wallOffset.set(700)
        rig.clockOffset.set(.seconds(700))
        try await Task.sleep(for: .milliseconds(300))
        #expect(rig.status(lease)?.network?.dns == .configured && rig.store.keys.count == 1)
        #expect(rig.sessions.value.reduce(0) { $0 + $1.adds } == 1)
    }

    @Test("taking back an administrator's grant holds, also when that grant is renewed later")
    func takenBackOverGrant() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        // The driver removes its entry only inside the network section, so
        // while the test holds that, the entry is still there.
        let answer = rig.fixture.supervisor.network.withSection { _ in withdraw(rig) } ?? nil
        #expect(answer == .cleaningUp)
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed } && withdraw(rig) == .withdrawn)
        try rig.grant()
        try await connectAgain(rig, lease, attempt: 2, launch: 1)
        let status = sliceStatus(rig.fixture, lease, attempt: 2)?.network
        #expect(status?.dns == .publicationHeld && status?.dnsHold == .notApproved && status?.dnsProposal != nil && rig.store.keys.isEmpty)
        #expect(approval(rig)?.approvals.isEmpty == true && approval(rig)?.proposal?.inUse == false && approval(rig)?.proposal?.reason == .takenBack)
    }

    @Test("a new name in the profile waits alone; its own yes brings it with the next connection")
    func addedName() async throws {
        let rig = try DNSFixture(alsoRendered: ["added.test"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(approve(rig, lease, try #require(rig.status(lease)?.network?.dnsProposal)) == .starting)
        try await connectAgain(rig, lease, attempt: 2, launch: 1, names: ["added.test"])
        // The approved name is in place, whatever macOS lists beside it.
        #expect(rig.store.keys.count == 1)
        let waiting = try #require(approval(rig)?.proposal)
        #expect(waiting.names.profileDomains.map(\.rawValue) == ["added.test"] && !waiting.inUse)
        // The status names it once the approved ones are proven in place; until then it says nothing about DNS.
        #expect(await eventually { sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dns == .configured })
        #expect(sliceStatus(rig.fixture, lease, attempt: 2)?.network?.dnsSkippedDomains.map(\.reason) == [.notApproved])
        #expect(approve(rig, lease, waiting.digest, attempt: 2) == .nextConnection)
        try await connectAgain(rig, lease, attempt: 3, launch: 2, names: ["added.test"])
        let both = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: ["corp.test", "added.test"].map { DNSDomain(rawValue: $0)! }, interfaceName: nil)
        #expect(try rig.store.value(#require(rig.store.keys.first)) == .entry(both))
    }

    @Test("a record that cannot be trusted holds everything and is not answered with a question, although a grant would fit")
    func unreadable() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let folder = rig.fixture.sandbox.root + "/dns-approvals", path = folder + "/" + DNSApproval.fileName(uid: 501, profileID: profileA)
        #expect(mkdir(folder, 0o700) == 0 && FileManager.default.createFile(atPath: path, contents: Data("{".utf8)) && chmod(path, 0o600) == 0)
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.network?.dnsHold == .approvalUnreadable && rig.status(lease)?.network?.dnsProposal == nil)
        #expect(approval(rig) == nil && rig.store.keys.isEmpty && rig.table.installs == 0)
    }

    @Test("a yes that cannot be kept approves nothing, and the question stays")
    func notSaved() async throws {
        let rig = try DNSFixture(), folder = rig.fixture.sandbox.root + "/dns-approvals"
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try #require(rig.status(lease)?.network?.dnsProposal)
        #expect(mkdir(folder, 0o755) == 0 && chmod(folder, 0o755) == 0)
        #expect(approve(rig, lease, digest) == .notSaved)
        #expect(rmdir(folder) == 0 && rig.status(lease)?.network?.dnsProposal == digest)
        #expect(approve(rig, lease, digest) == .starting)
    }

    @Test("a digest nobody asked about for ten minutes no longer counts; a stopped connection has none")
    func idle() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let old = try #require(rig.status(lease)?.network?.dnsProposal)
        // Reading it again keeps it; the steady status questions do not.
        rig.clockOffset.set(.seconds(590))
        #expect(approval(rig)?.proposal?.digest == old)
        rig.clockOffset.set(.seconds(590 + 590))
        #expect(rig.status(lease)?.network?.dnsProposal == old)
        rig.clockOffset.set(.seconds(590 + 601))
        #expect(approve(rig, lease, old) == .changed)
        let new = try #require(approval(rig)?.proposal?.digest)
        #expect(new != old && rig.status(lease)?.network?.dnsProposal == new)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(approval(rig)?.proposal == nil && approve(rig, lease, new) == .notWaiting)
    }

    @Test("taking back while the names are being put in place: never left there, and never called gone too early", arguments: [false, true])
    func takenBackDuringConnect(added: Bool) async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let answer = Locked<DNSWithdrawResult?>(nil), supervisor = Locked<EngineSupervisor?>(rig.fixture.supervisor)
        let takeBack: @Sendable () -> Void = {
            guard answer.value == nil, let supervisor = supervisor.value,
                  case .success(let result) = supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection) else { return }
            answer.set(result)
        }
        if added {
            rig.onSession = { $0.onAdd = takeBack }
        } else {
            let table = rig.table, dumps = Locked(0)
            table.onDump = {
                guard table.installs == 1 else { return }
                dumps.set(dumps.value + 1)
                if dumps.value == 2 { takeBack() }
            }
        }
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        supervisor.set(nil)
        // No clock moved: nothing here waits for the 15 second check.
        #expect(await eventually { rig.store.keys.isEmpty && rig.table.rows.isEmpty })
        #expect(answer.value == .cleaningUp && rig.status(lease)?.engineState == .up)
        #expect(await eventually { withdraw(rig) == .withdrawn })
        if !added { #expect(rig.sessions.value.allSatisfy { $0.adds == 0 }) }
    }

    @Test("taking back after the approval was read and before the question exists: it waits afterwards, with the reason")
    func takenBackBeforeQuestion() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(approve(rig, lease, try #require(rig.status(lease)?.network?.dnsProposal)) == .starting)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        // The neighbour's way is looked up between the two.
        let neighbour = try #require(IPAddressLiteral(rawValue: "198.51.100.52"))
        let answer = Locked<DNSWithdrawResult?>(nil)
        rig.fixture.harness.routes.onGet = { [weak rig] asked in
            guard asked.address == neighbour, answer.value == nil, let rig, sliceStatus(rig.fixture, lease, attempt: 2) != nil,
                  case .success(let result) = rig.fixture.supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection) else { return }
            answer.set(result)
        }
        try await connectAgain(rig, lease, attempt: 2, launch: 1)
        rig.fixture.harness.routes.onGet = nil
        let network = sliceStatus(rig.fixture, lease, attempt: 2)?.network
        #expect(answer.value == .withdrawn && network?.dnsHold == .notApproved && network?.dnsProposal != nil)
        #expect(await eventually { rig.store.keys.isEmpty && rig.table.rows.isEmpty })
    }

    @Test("a yes that was under way when the user took back does not count; the new question does")
    func takenBackDuringQuestion() async throws {
        let rig = try DNSFixture()
        try rig.grant()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let shown = try #require(approval(rig)?.proposal?.digest)
        _ = withdraw(rig)
        #expect(approve(rig, lease, shown) == .changed && approval(rig)?.approvals.isEmpty == true)
        #expect(approve(rig, lease, try #require(approval(rig)?.proposal?.digest)) == .nextConnection)
    }

    @Test("two answers to one question at once: one counts")
    func twoAnswers() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try #require(rig.status(lease)?.network?.dnsProposal), results = Locked<[DNSApproveResult?]>([])
        DispatchQueue.concurrentPerform(iterations: 2) { _ in
            let result = approve(rig, lease, digest)
            results.update { $0.append(result) }
        }
        #expect(Set(results.value) == [.starting, .notWaiting])
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        #expect(rig.sessions.value.reduce(0) { $0 + $1.adds } == 1)
    }

    @Test("the gateway sends other names after a reconnect: the old question is gone")
    func changedAfterReconnect() async throws {
        let rig = try DNSFixture()
        let (lease, runner) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try #require(rig.status(lease)?.network?.dnsProposal)
        // Nothing can be approved while the VPN reconnects; the same question is back when nothing changed.
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        #expect(rig.status(lease)?.network?.dnsProposal == nil && approve(rig, lease, digest) == .notWaiting)
        runner.push(.metadata(pushed))
        #expect(await eventually { rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsProposal == digest })
        #expect(rig.status(lease)?.network?.dnsChangedSinceConnect == false)
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        runner.push(.metadata(try routedMetadata(split: ["lab.test"])))
        #expect(await eventually { rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsProposal == nil })
        #expect(approve(rig, lease, digest) == .notWaiting)
        // Until the next connect the app can say why nothing waits.
        #expect(rig.status(lease)?.network?.dnsChangedSinceConnect == true)
        try await connectAgain(rig, lease, attempt: 2, launch: 1)
        let next = sliceStatus(rig.fixture, lease, attempt: 2)?.network
        #expect(next?.dnsChangedSinceConnect == false && next?.dnsProposal != nil)
    }

    @Test("another profile has nothing, and a connection without a user is refused; a profile never approved has nothing to take back")
    func nothingThere() async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(rig.status(lease)?.network?.dnsProposal != nil && withdraw(rig) == .absent)
        #expect(value(rig.fixture.supervisor.dnsApproval(profileID: profileB, connection: fixtureConnection)) == DNSApprovalResult(approvals: [], proposal: nil))
        #expect(value(rig.fixture.supervisor.withdrawDNS(profileID: profileA, connection: EngineConnectionToken())) == nil)
    }

    /// The app's side of one connection: real frames through the router, read
    /// with the app's decoders. The same in a build with and without OpenVPN.
    private struct WireApp {
        let router: HelperRequestRouter, version: UInt16

        init(_ rig: DNSFixture, version: UInt16) throws {
            let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion, openVPN = PrivilegedIPCWireContract.openVPNProtocolVersion
            router = HelperRequestRouter(healthProvider: FoundationHealthProvider(), coordinator: rig.fixture.coordinator,
                                         engineSupervisor: rig.fixture.supervisor, clientUID: fixtureConnection.uid, protocolVersions: [1, 2, slice, openVPN])
            self.version = version
            let offered = [1, 2, slice, openVPN].filter { $0 <= version }.map(String.init).joined(separator: ",")
            let answer = try ResultPayloadDecoders.decodeNegotiate(send("negotiate", "{\"supportedProtocolVersions\":[\(offered)]}", 0))
            try #require(answer.selectedProtocolVersion == version)
        }

        private func send(_ operation: String, _ payload: String, _ version: UInt16) throws -> JSONValue {
            try read(Data("{\"operation\":\"\(operation)\",\"payload\":\(payload),\"protocolVersion\":\(version),\"requestID\":\"\(RequestID().rawValue)\",\"wireEnvelopeVersion\":1}".utf8), version)
        }

        private func read(_ request: Data, _ version: UInt16) throws -> JSONValue {
            let frame = try WireEnvelopeCodec.decodeResponseFrame(#require(router.handle(request).0))
            guard case .success(let value) = frame.body, frame.protocolVersion == version || version == 0 else { throw LeaseTestError.unexpectedBody }
            return value
        }

        func network(_ lease: CreatedLease) throws -> EngineNetworkReport {
            let request = EngineStatusRequest(profileID: profileA, leaseID: lease.leaseID, capability: try LeaseCapability(copying: lease.capabilityBytes), attemptID: attempt(1))
            let frame = try WireEnvelopeCodec.encodeEngineStatusRequest(requestID: RequestID(), protocolVersion: version, request: request)
            let status = try ResultPayloadDecoders.decodeEngineStatus(read(frame.withUnsafeBytes { Data($0) }, version), routeSlice: true,
                                                                      openVPN: PrivilegedIPCWireContract.hasOpenVPN(version))
            return try #require(status.network)
        }

        func approve(_ lease: CreatedLease, _ digest: DNSProposalDigest) throws -> DNSApproveResult {
            let request = DNSApproveRequest(profileID: profileA, leaseID: lease.leaseID, capability: try LeaseCapability(copying: lease.capabilityBytes), attemptID: attempt(1), digest: digest)
            let frame = try WireEnvelopeCodec.encodeDNSApproveRequest(requestID: RequestID(), protocolVersion: version, request: request)
            return try ResultPayloadDecoders.decodeDNSApprove(read(frame.withUnsafeBytes { Data($0) }, version))
        }

        func approval() throws -> DNSApprovalResult {
            try ResultPayloadDecoders.decodeDNSApproval(send("dns.approval", "{\"profileID\":\"\(profileA.rawValue)\"}", version))
        }

        func withdraw() throws -> DNSWithdrawResult {
            try ResultPayloadDecoders.decodeDNSWithdraw(send("dns.withdraw", "{\"profileID\":\"\(profileA.rawValue)\"}", version))
        }
    }

    @Test("an OpenConnect VPN's names over the wire, with and without OpenVPN spoken: waiting, starting, in place, read and taken back",
          arguments: [PrivilegedIPCWireContract.routeSliceProtocolVersion, PrivilegedIPCWireContract.openVPNProtocolVersion])
    func overTheWire(version: UInt16) async throws {
        let rig = try DNSFixture(), app = try WireApp(rig, version: version)
        let lease = try rig.fixture.lease(profileA, 1)
        // Only the connection that started it may approve.
        guard case .success = rig.fixture.supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)),
                                                           connection: app.router.connection, routeSlice: true) else { throw LeaseTestError.unexpectedBody }
        let runner = try #require(await rig.fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(pushed))
        #expect(await eventually { rig.status(lease)?.engineState == .up })

        let waiting = try app.network(lease), digest = try #require(waiting.dnsProposal)
        #expect(waiting.dns == .publicationHeld && waiting.dnsHold == .notApproved && waiting.dnsStarting == nil)
        let asked = try app.approval(), proposal = try #require(asked.proposal)
        #expect(asked.approvals.isEmpty && proposal.digest == digest && proposal.reason == .first)
        #expect(proposal.names.gatewayDomains.map(\.rawValue) == ["corp.test"] && proposal.gateways.keys.map(\.isPin) == [true])

        // The start waits for its turn, so the status after the yes shows it.
        let network = rig.fixture.supervisor.network
        let inside = DispatchSemaphore(value: 0), leave = DispatchSemaphore(value: 0)
        Thread.detachNewThread { _ = network.withSection { _ in inside.signal(); leave.wait() } }
        do {
            defer { leave.signal() }
            try #require(await eventually { inside.wait(timeout: .now()) == .success })
            #expect(try app.approve(lease, digest) == .starting)
            let starting = try app.network(lease)
            #expect(starting.dnsStarting == digest && starting.dnsProposal == nil && starting.dnsLastStart == nil)
        }
        #expect(await eventually { (try? app.network(lease))?.dnsLastStart != nil })
        let configured = try app.network(lease)
        #expect(configured.dns == .configured && configured.dnsLastStart == .init(digest: digest, end: .configured) && configured.dnsStarting == nil)
        #expect(configured.dnsPlan?.firstMatchDomain?.rawValue == "corp.test" && configured.dnsPlan?.matchDomainCount == 1)
        let entry = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [DNSDomain(rawValue: "corp.test")!], interfaceName: nil)
        #expect(rig.store.keys.count == 1)
        #expect(try rig.store.value(#require(rig.store.keys.first)) == .entry(entry))
        let kept = try app.approval()
        #expect(kept.proposal == nil && kept.approvals.map(\.isCurrent) == [true] && kept.approvals.map(\.names) == [proposal.names])
        #expect(kept.approvals.map(\.gateways) == [proposal.gateways])

        let taken = try app.withdraw()
        #expect(taken == .withdrawn || taken == .cleaningUp)
        // Asked again until its names are proven gone.
        #expect(await eventually { (try? app.withdraw()) == .withdrawn && rig.store.keys.isEmpty })
        let after = try app.approval()
        #expect(after.approvals.isEmpty && after.proposal?.reason == .takenBack)
        #expect(await eventually { (try? app.network(lease)).map { $0.dns != .configured } == true })
    }
}

@Suite("Route slice: names started while connected")
struct RouteSliceNamesWhileConnectedTests {
    private let pushed: EngineNetworkMetadata

    init() throws { pushed = try routedMetadata(split: ["corp.test"]) }

    enum Kind: CaseIterable { case openConnect, openVPN }

    private func start(_ rig: DNSFixture, _ kind: Kind) async throws -> (CreatedLease, FakeRunner) {
        guard kind == .openVPN else { return try await startSlice(rig.fixture, metadata: pushed) }
        let lease = try rig.fixture.lease(profileA, 1)
        return (lease, try await startOpenVPNSlice(rig.fixture, lease, metadata: pushed))
    }

    private func value<T>(_ answer: EngineServiceAnswer<T>) -> T? { if case .success(let value) = answer { value } else { nil } }

    private func approve(_ rig: DNSFixture, _ lease: CreatedLease, _ digest: DNSProposalDigest) -> DNSApproveResult? {
        lease.capabilityBytes.withUnsafeBytes {
            value(rig.fixture.supervisor.approveDNS(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), digest: digest,
                                                    capability: $0, connection: fixtureConnection))
        }
    }

    private func withdraw(_ rig: DNSFixture) -> DNSWithdrawResult? {
        value(rig.fixture.supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection))
    }

    private func waiting(_ rig: DNSFixture, _ lease: CreatedLease) throws -> DNSProposalDigest {
        try #require(rig.status(lease)?.network?.dnsProposal)
    }

    /// Runs `work` once, in the start, right before the server's host route is written.
    private func beforeTheFirstWrite(_ rig: DNSFixture, _ work: @escaping @Sendable () -> Void) {
        let done = Locked(false)
        rig.fixture.harness.routes.onAdd = { route in
            guard route == serverHost, !done.value else { return }
            done.set(true)
            work()
        }
    }

    /// Runs `work` once, in the start, right after the resolver was added.
    private func afterTheAdd(_ rig: DNSFixture, _ work: @escaping @Sendable () -> Void) {
        let done = Locked(false)
        rig.onSession = { session in
            session.onAdd = {
                guard !done.value else { return }
                done.set(true)
                work()
            }
        }
    }

    /// The runner says that it reconnects; back when the engine knows.
    private func reconnecting(_ rig: DNSFixture, _ lease: CreatedLease, _ runner: FakeRunner) -> @Sendable () -> Void {
        return { [weak supervisor = rig.fixture.supervisor] in
            runner.push(.reconnecting)
            for _ in 0..<2_000 {
                guard let supervisor else { return }
                if sliceStatus(supervisor, lease)?.engineState == .reconnecting { return }
                usleep(1_000)
            }
            Issue.record("the engine never saw the reconnect")
        }
    }

    private func adds(_ rig: DNSFixture) -> Int { rig.sessions.value.reduce(0) { $0 + $1.adds } }

    private func isClean(_ rig: DNSFixture) -> Bool {
        rig.store.keys.isEmpty && rig.table.rows.isEmpty && !rig.fixture.harness.routes.rows.contains(RouteTableDouble.row(for: serverHost))
    }

    @Test("the names work after the yes in the same connection, and a disconnect leaves nothing", arguments: Kind.allCases)
    func sameConnection(kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease), routes = rig.status(lease)?.network?.installedRouteCount
        #expect(rig.status(lease)?.network?.dnsStarting == nil && rig.status(lease)?.network?.dnsLastStart == nil)
        #expect(approve(rig, lease, digest) == .starting)
        // Whichever moment the first status sees: the start, or how it ended.
        let first = try #require(rig.status(lease)?.network)
        #expect(first.dnsStarting == digest || first.dnsLastStart?.digest == digest)
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart != nil })
        let after = try #require(rig.status(lease)?.network)
        #expect(after.dnsLastStart == .init(digest: digest, end: .configured) && after.dnsStarting == nil)
        #expect(after.dns == .configured && after.dnsHold == nil && after.dnsProposal == nil)
        // The host routes of the server and of its neighbour.
        #expect(after.installedRouteCount == routes.map { $0 + 2 } && adds(rig) == 1 && rig.outsideWrites.value == 0)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
        #expect(try rig.fixture.journalEngine(lease) == nil)
    }

    @Test("a start that waits behind another change says so, and a teardown before its turn leaves nothing for it to do", arguments: Kind.allCases)
    func queuedBehindTeardown(kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease), network = rig.fixture.supervisor.network
        let inside = DispatchSemaphore(value: 0), leave = DispatchSemaphore(value: 0)
        Thread.detachNewThread { _ = network.withSection { _ in inside.signal(); leave.wait() } }
        #expect(await eventually { inside.wait(timeout: .now()) == .success })
        #expect(approve(rig, lease, digest) == .starting)
        let status = try #require(rig.status(lease)?.network)
        #expect(status.dnsStarting == digest && status.dnsLastStart == nil && status.dnsHold == nil && status.dnsProposal == nil)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(rig.status(lease)?.network?.dnsStarting == nil)
        leave.signal()
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        #expect(rig.status(lease)?.network?.dnsLastStart == nil && adds(rig) == 0 && rig.table.installs == 0)
    }

    @Test("a start that gets its turn only after its engine is gone keeps the helper from ending until then")
    func outlivesItsEngine() async throws {
        let scheduler = HoldingScheduler(), rig = try DNSFixture(scheduler: scheduler), supervisor = rig.fixture.supervisor
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try waiting(rig, lease)
        scheduler.hold()
        #expect(approve(rig, lease, digest) == .starting)
        scheduler.letPass()
        #expect(scheduler.heldCount == 1)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { rig.status(lease)?.engineState == .exited && (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        // Long enough for whatever else the teardown still had to do.
        try await Task.sleep(for: .milliseconds(300))
        #expect(!supervisor.isIdle)
        scheduler.release()
        #expect(await eventually { supervisor.isIdle })
        #expect(adds(rig) == 0 && rig.table.installs == 0 && rig.serverHostAdds == 0)
    }

    /// Its teardown waits for the network section, which the look holds.
    @Test("a look at the routes that is under way keeps the helper from ending, also when its VPN stops meanwhile")
    func lookUnderWay() async throws {
        let rig = try DNSFixture(routeCheckInterval: .milliseconds(20)), supervisor = rig.fixture.supervisor
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        #expect(await eventually { rig.status(lease)?.engineState == .up })
        let isInside = Locked(false), release = DispatchSemaphore(value: 0)
        // Also when the test ends early: the look would wait for good.
        defer { release.signal() }
        // The double runs this once, so the teardown's own reads do not wait.
        rig.fixture.harness.snapshot.afterAttachedRead = {
            isInside.set(true)
            release.wait()
        }
        #expect(await eventually { isInside.value })
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        // Long enough for all of the teardown that does not need the section.
        try await Task.sleep(for: .milliseconds(300))
        let wasIdle = supervisor.isIdle
        release.signal()
        #expect(!wasIdle)
        #expect(await eventually { supervisor.isIdle && (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("a stop during the start, before its first write or after its last: nothing stays, and no end is told", arguments: [false, true], Kind.allCases)
    func stopped(added: Bool, kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease)
        let stop: @Sendable () -> Void = { [weak supervisor = rig.fixture.supervisor] in
            _ = lease.capabilityBytes.withUnsafeBytes {
                supervisor?.stop(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), capability: $0)
            }
        }
        if added { afterTheAdd(rig, stop) } else { beforeTheFirstWrite(rig, stop) }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && adds(rig) == (added ? 1 : 0))
        #expect(try rig.fixture.journalEngine(lease) == nil)
        #expect(rig.status(lease)?.network?.dnsStarting == nil && rig.status(lease)?.network?.dnsLastStart == nil)
    }

    @Test("a reconnect before the first write undoes the start, which goes on once after it with the same DNS", arguments: Kind.allCases)
    func reconnectBefore(kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, runner) = try await start(rig, kind)
        let digest = try waiting(rig, lease)
        beforeTheFirstWrite(rig, reconnecting(rig, lease, runner))
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.serverHostAdds == 1 && isClean(rig) && rig.status(lease)?.engineState == .reconnecting })
        #expect(rig.status(lease)?.network?.dnsStarting == digest && adds(rig) == 0)
        runner.push(.metadata(pushed))
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart == .init(digest: digest, end: .configured) })
        #expect(rig.serverHostAdds == 2 && adds(rig) == 1 && rig.status(lease)?.engineState == .up)
    }

    @Test("a reconnect right after the add: the start stands, and only what is seen after the reconnect ends it", arguments: Kind.allCases)
    func reconnectAfter(kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, runner) = try await start(rig, kind)
        let digest = try waiting(rig, lease)
        afterTheAdd(rig, reconnecting(rig, lease, runner))
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { adds(rig) == 1 && rig.status(lease)?.engineState == .reconnecting })
        try await Task.sleep(for: .milliseconds(300))
        let proving = try #require(rig.status(lease)?.network)
        #expect(proving.dnsStarting == digest && proving.dnsLastStart == nil)
        #expect(proving.dns == .publicationHeld && proving.dnsHold == nil && proving.dnsPlan == nil)
        runner.push(.metadata(pushed))
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart == .init(digest: digest, end: .configured) })
        #expect(adds(rig) == 1)
    }

    @Test("names withdrawn before they were configured: the start has failed, and they are being cleaned up until proven gone")
    func withdrawnWhileProving() async throws {
        let rig = try DNSFixture()
        let (lease, runner) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try waiting(rig, lease)
        // During a reconnect the driver reads the approval, not the entry.
        afterTheAdd(rig, reconnecting(rig, lease, runner))
        #expect(approve(rig, lease, digest) == .starting)
        // The host routes are told once the driver has the names.
        #expect(await eventually { rig.status(lease)?.network?.installedRouteCount == 4 && rig.status(lease)?.engineState == .reconnecting })
        // Another writer's entry at the key is never deleted, so the clean-up cannot end at once.
        let key = try #require(rig.store.keys.first)
        rig.store.foreignUpdate(key, to: .entry(try ResolverEntry(servers: [address("198.51.100.54")], matchDomains: [DNSDomain(rawValue: "corp.test")!], interfaceName: nil)))
        let record = rig.fixture.sandbox.root + "/dns-approvals/" + DNSApproval.fileName(uid: 501, profileID: profileA)
        try Data("{".utf8).write(to: URL(fileURLWithPath: record))
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart == .init(digest: digest, end: .failed) })
        let going = try #require(rig.status(lease)?.network)
        #expect(going.dnsStarting == nil && [.cleanupPending, .failedCleanupPending].contains(going.dns))
        #expect(await eventually(timeout: .seconds(30)) { rig.status(lease)?.network?.dns == .failedCleanupPending })
        #expect(rig.store.keys == [key] && rig.status(lease)?.network?.dnsLastStart?.end == .failed)
    }

    @Test("a driver without a label: a start shows as starting while it proves readiness, and as clean-up once it is over or withdrawn")
    func unlabelledDriver() {
        func shown(_ phase: DNSDriver.Phase, isStarting: Bool, hasEnded: Bool) -> ResolverLifecycle.Label? {
            EngineSupervisor.shownLabel(.none, phase: phase, isStarting: isStarting, hasEnded: hasEnded)
        }
        #expect(shown(.proving, isStarting: true, hasEnded: false) == nil)
        #expect(shown(.proving, isStarting: false, hasEnded: true) == .cleanupPending)
        for isStarting in [false, true] { #expect(shown(.withdrawing, isStarting: isStarting, hasEnded: !isStarting) == .cleanupPending) }
        let nothing = ResolverLifecycle.Label.none
        for phase in [DNSDriver.Phase.proving, .withdrawing] { #expect(shown(phase, isStarting: false, hasEnded: false) == nothing) }
        #expect(shown(.other, isStarting: false, hasEnded: true) == nothing)
        for phase in [DNSDriver.Phase.proving, .withdrawing, .other] {
            #expect(EngineSupervisor.shownLabel(.dnsConfigured, phase: phase, isStarting: true, hasEnded: false) == .dnsConfigured)
        }
    }

    @Test("other DNS after the reconnect ends the start, once, and nothing is put in place", arguments: [false, true], Kind.allCases)
    func otherDNS(added: Bool, kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, runner) = try await start(rig, kind)
        let digest = try waiting(rig, lease), work = reconnecting(rig, lease, runner)
        if added { afterTheAdd(rig, work) } else { beforeTheFirstWrite(rig, work) }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.status(lease)?.engineState == .reconnecting })
        runner.push(.metadata(try routedMetadata(split: ["lab.test"])))
        #expect(await eventually { rig.status(lease)?.network?.dnsChangedSinceConnect == true })
        let ended = EngineNetworkReport.DNSLastStart(digest: digest, end: .held(nil))
        #expect(rig.status(lease)?.network?.dnsStarting == nil && rig.status(lease)?.network?.dnsLastStart == ended)
        #expect(await eventually { rig.store.keys.isEmpty && rig.table.rows.isEmpty })
        #expect(rig.status(lease)?.engineState == .up && rig.status(lease)?.network?.dnsLastStart == ended && adds(rig) == (added ? 1 : 0))
    }

    @Test("a yes taken back during the start: the start is over at once, the names go, and a new yes is a start of its own", arguments: [false, true], Kind.allCases)
    func takenBack(added: Bool, kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease), seen = Locked<EngineNetworkReport?>(nil)
        let takeBack: @Sendable () -> Void = { [weak supervisor = rig.fixture.supervisor] in
            guard let supervisor else { return }
            _ = supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection)
            seen.set(sliceStatus(supervisor, lease)?.network)
        }
        if added { afterTheAdd(rig, takeBack) } else { beforeTheFirstWrite(rig, takeBack) }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { seen.value != nil })
        #expect(seen.value?.dnsStarting == nil && seen.value?.dnsLastStart == .init(digest: digest, end: .held(.notApproved)))
        #expect(seen.value?.dnsProposal != nil && seen.value?.dnsProposal != digest)
        // What it added may still be there, so nothing says that it is gone.
        #expect(seen.value?.dns == .cleanupPending && seen.value?.dnsHold == nil)
        #expect(await eventually { rig.store.keys.isEmpty && rig.table.rows.isEmpty } && rig.status(lease)?.engineState == .up)
        #expect(await eventually { withdraw(rig) == .withdrawn })
        #expect(rig.status(lease)?.network?.dnsLastStart?.end == .held(.notApproved))
        let again = try waiting(rig, lease)
        // After names were in place once, the next ones come with the next connection.
        #expect(approve(rig, lease, again) == (added ? .nextConnection : .starting))
        guard !added else { return }
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart == .init(digest: again, end: .configured) } && adds(rig) == 1)
    }

    @Test("a taking back that cannot be saved, during the start: the yes still counts, so the start goes on to its end", arguments: [false, true])
    func takingBackNotSaved(added: Bool) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try waiting(rig, lease), answer = Locked<DNSWithdrawResult?>(nil), fileSystem = rig.fixture.sandbox.fileSystem
        let takeBack: @Sendable () -> Void = { [weak supervisor = rig.fixture.supervisor] in
            guard let supervisor else { return }
            // The new file's own flush fails, so the earlier decision stays.
            fileSystem.inject(.synchronize)
            if case .success(let result) = supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection) { answer.set(result) }
        }
        if added { afterTheAdd(rig, takeBack) } else { beforeTheFirstWrite(rig, takeBack) }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart != nil })
        #expect(answer.value == .notSaved && rig.status(lease)?.network?.dnsLastStart == .init(digest: digest, end: .configured))
        #expect(rig.status(lease)?.network?.dns == .configured && rig.status(lease)?.network?.dnsProposal == nil)
        #expect(rig.store.keys.count == 1 && adds(rig) == 1)
        // Asked again, it is saved and the names go.
        #expect(withdraw(rig) != .notSaved)
        #expect(await eventually { withdraw(rig) == .withdrawn && rig.table.rows.isEmpty } && rig.store.keys.isEmpty)
    }

    @Test("a taking back that cannot be saved leaves an open question as it was")
    func takingBackNotSavedKeepsQuestion() async throws {
        let rig = try DNSFixture()
        // A grant that names the profile, so that a taking back is written down.
        try rig.grant(servers: ["198.51.100.54"])
        let (lease, _) = try await startSlice(rig.fixture, metadata: pushed)
        let digest = try waiting(rig, lease)
        rig.fixture.sandbox.fileSystem.inject(.createFile)
        #expect(withdraw(rig) == .notSaved && rig.status(lease)?.network?.dnsProposal == digest)
        #expect(withdraw(rig) == .withdrawn)
        #expect(try waiting(rig, lease) != digest)
    }

    @Test("taken back and approved again at once, during the start: what the first yes added goes, and it never ends the second", arguments: [false, true], Kind.allCases)
    func approvedAgain(added: Bool, kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease), second = Locked<DNSProposalDigest?>(nil), answer = Locked<DNSApproveResult?>(nil)
        let again: @Sendable () -> Void = { [weak supervisor = rig.fixture.supervisor] in
            guard let supervisor else { return }
            _ = supervisor.withdrawDNS(profileID: profileA, connection: fixtureConnection)
            guard let next = sliceStatus(supervisor, lease)?.network?.dnsProposal else { return }
            second.set(next)
            let result = lease.capabilityBytes.withUnsafeBytes {
                supervisor.approveDNS(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), digest: next, capability: $0, connection: fixtureConnection)
            }
            if case .success(let value) = result { answer.set(value) }
        }
        if added { afterTheAdd(rig, again) } else { beforeTheFirstWrite(rig, again) }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { answer.value == .starting })
        let next = try #require(second.value)
        #expect(next != digest)
        let end: EngineNetworkReport.DNSLastStart.End = added ? .held(nil) : .configured
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart == .init(digest: next, end: end) })
        if added {
            #expect(await eventually { rig.store.keys.isEmpty && rig.table.rows.isEmpty })
            #expect(rig.status(lease)?.network?.dnsLastStart?.end == .held(nil))
        } else {
            #expect(rig.store.keys.count == 1 && rig.serverHostAdds == 2)
        }
        #expect(adds(rig) == 1 && rig.status(lease)?.engineState == .up)
    }

    @Test("a taking back that may not last is said to be not saved, and still ends the names, also when they are approved again at once", arguments: Kind.allCases)
    func uncertainTakingBack(kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        #expect(approve(rig, lease, try waiting(rig, lease)) == .starting)
        #expect(await eventually { rig.status(lease)?.network?.dns == .configured })
        // The file is written and in place; only the folder's own flush fails.
        rig.fixture.sandbox.fileSystem.inject(.synchronize, skip: 1)
        #expect(withdraw(rig) == .notSaved)
        #expect(approve(rig, lease, try waiting(rig, lease)) == .nextConnection)
        #expect(await eventually { rig.status(lease)?.network?.dns == .failed && rig.store.keys.isEmpty && rig.table.rows.isEmpty })
        #expect(rig.status(lease)?.engineState == .up && adds(rig) == 1)
    }

    @Test("a start that stays inside past the teardown's limit keeps the clean-up pending, also for a retry; the retry after it cleans up", arguments: Kind.allCases)
    func startOutlastsTeardown(kind: Kind) async throws {
        // The connect has the same limit: long enough for a busy Mac.
        let rig = try DNSFixture(reapTimeout: .milliseconds(300), networkApplyTimeout: .seconds(5))
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease), inside = Locked(false), leave = DispatchSemaphore(value: 0)
        afterTheAdd(rig) { inside.set(true); leave.wait() }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { inside.value })
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually(timeout: .seconds(30)) { rig.status(lease)?.engineState == .exited })
        func remove() { _ = send(rig.fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes)) }
        for _ in 0..<2 {
            #expect(try rig.fixture.journalEngine(lease)?.network?.resolvers?.count == 1)
            #expect(rig.store.keys.count == 1 && rig.table.rows.count == 1)
            remove()
            try await Task.sleep(for: .milliseconds(200))
        }
        leave.signal()
        #expect(await eventually {
            remove()
            return (try? rig.fixture.journalEngine(lease)) == .some(nil)
        })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty && adds(rig) == 1)
    }

    @Test("the room for server routes counts what the leases own now, up to each limit")
    func room() throws {
        func view(own: Int, others: Int) throws -> RouteSlicePlan.OwnershipView {
            let mine = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-0000000000a1")), other = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-0000000000b1"))
            var view = RouteSlicePlan.OwnershipView.empty
            view.tunnelRoutes = (0..<own).map { _ in .init(owner: mine, route: otherNet) } + (0..<others).map { _ in .init(owner: other, route: gatewayNet) }
            return view
        }
        let mine = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-0000000000a1"))
        func capacity(own: Int, others: Int = 0, journaled: Int = 0) throws -> Int {
            EngineSupervisor.dnsRouteCapacity(of: mine, in: try view(own: own, others: others), journaled: journaled)
        }
        #expect(try capacity(own: 511) == 1 && capacity(own: 512) == 0 && capacity(own: 510, journaled: 1) == 1 && capacity(own: 512, journaled: 9) == 0)
        #expect(try capacity(own: 1, others: 2_046) == 1 && capacity(own: 1, others: 2_047) == 0 && capacity(own: 1, others: 2_045, journaled: 1) == 1)
    }

    enum Step: CaseIterable { case route, guardWrite, resolver }

    @Test("a step that fails leaves the VPN connected as it was, with nothing behind, and says so", arguments: Step.allCases, Kind.allCases)
    func failedStep(step: Step, kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease), routes = rig.status(lease)?.network?.installedRouteCount
        switch step {
        case .route: rig.fixture.harness.routes.fail(.add(serverHost), with: .exists)
        case .guardWrite: rig.table.failEveryInstall = .refused
        case .resolver: rig.onSession = { $0.failNext = .exists }
        }
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart == .init(digest: digest, end: .failed) })
        #expect(await eventually { isClean(rig) })
        let after = try #require(rig.status(lease))
        #expect(after.engineState == .up && after.network?.dns == .failed && after.network?.installedRouteCount == routes)
        #expect(try rig.fixture.journalEngine(lease)?.network?.resolvers?.isEmpty != false)
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
    }

    @Test("a local network with the server's address came since the connect: nothing is put in place; when it is gone, the names start", arguments: [false, true], Kind.allCases)
    func localNetworkCame(isGone: Bool, kind: Kind) async throws {
        let rig = try DNSFixture(routeCheckInterval: .milliseconds(40))
        let routes = rig.fixture.harness.routes, snapshot = rig.fixture.harness.snapshot, lan = prefix("198.51.100.0/24")
        let (lease, _) = try await start(rig, kind)
        let vpnRow = RouteTableDouble.row(for: otherNet), lanRow = KernelRoute(prefix: lan, gateway: .link(index: 5), interfaceIndex: 5, flags: UInt32(RTF_UP))
        #expect(routes.rows.contains(vpnRow))
        routes.place(lanRow)
        snapshot.lock.withLock { snapshot.lans = [lan] }
        // The VPN keeps the route that its DNS server needs.
        let kept = EngineNetworkReport.Skipped(prefix: otherNet.prefix, reason: .localNetworkKept)
        #expect(await eventually { rig.status(lease)?.network?.skipped.contains(kept) == true })
        if isGone {
            routes.drop(lanRow)
            snapshot.lock.withLock { snapshot.lans = [] }
            #expect(await eventually { rig.status(lease)?.network?.skipped.contains(kept) == false })
        }
        #expect(routes.rows.contains(vpnRow) && rig.status(lease)?.network?.installedRouteCount == 2)
        let digest = try waiting(rig, lease)
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.status(lease)?.network?.dnsLastStart?.digest == digest })
        let after = try #require(rig.status(lease))
        #expect(after.engineState == .up && after.network?.failure == nil)
        if isGone {
            #expect(after.network?.dnsLastStart?.end == .configured && after.network?.installedRouteCount == 4 && adds(rig) == 1)
        } else {
            guard case .held = after.network?.dnsLastStart?.end else { Issue.record("not held: \(String(describing: after.network?.dnsLastStart))"); return }
            #expect(isClean(rig) && adds(rig) == 0 && rig.serverHostAdds == 0 && after.network?.installedRouteCount == 2)
        }
        _ = rig.fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? rig.fixture.journalEngine(lease)) == .some(nil) })
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }

    /// Not covered with OpenVPN: it needs the administrator's grant, which never
    /// speaks for an OpenVPN profile.
    @Test("another VPN got the name since the connect: it keeps it, and the start brings the other names or none", arguments: [false, true])
    func nameOfAnotherVPN(hasOtherName: Bool) async throws {
        let rig = try DNSFixture(alsoRendered: ["lab.test"])
        // The grant is for the other VPN; its entry for this one is for another server.
        try rig.grant(servers: ["198.51.100.54"], second: (["203.0.113.153"], ["corp.test"]))
        twoProfiles(rig)
        let split = hasOtherName ? ["corp.test", "lab.test"] : ["corp.test"]
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: split))
        #expect(rig.store.keys.isEmpty)
        let b = try await startOther(rig, domain: "corp.test")
        let first = try #require(rig.store.keys.first), kept = rig.store.value(first), digest = try waiting(rig, a)
        #expect(rig.store.keys.count == 1)
        #expect(approve(rig, a, digest) == .starting)
        #expect(await eventually { rig.status(a)?.network?.dnsLastStart?.digest == digest })
        #expect(rig.store.value(first) == kept && rig.status(a)?.engineState == .up)
        #expect(sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState == .up)
        if hasOtherName {
            #expect(rig.status(a)?.network?.dnsLastStart?.end == .configured && rig.store.keys.count == 2)
            let own = try #require(rig.store.keys.first { $0 != first })
            let rest = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [DNSDomain(rawValue: "lab.test")!], interfaceName: nil)
            #expect(rig.store.value(own) == .entry(rest))
        } else {
            #expect(rig.status(a)?.network?.dnsLastStart?.end == .held(.namesHeld) && rig.store.keys == [first])
        }
        _ = rig.fixture.stop(a, profileA, attempt(1))
        #expect(await eventually { rig.status(a)?.engineState == .exited && rig.store.keys == [first] })
    }

    /// How far a withdrawal came before the other VPN connected.
    enum Withdrawal: CaseIterable { case finished, checking, entryLeft, guardLeft }

    @Test("names taken back while connected are free for another VPN once their entry and guard are proven gone, and not before", arguments: Withdrawal.allCases)
    func namesFreeAfterTakingBack(how: Withdrawal) async throws {
        let rig = try DNSFixture()
        try rig.grant(second: (["203.0.113.153"], ["corp.test"]))
        twoProfiles(rig)
        let (a, _) = try await startSlice(rig.fixture, metadata: try routedMetadata(includes: ["198.51.100.0/25"], split: ["corp.test"]))
        #expect(await eventually { rig.status(a)?.network?.dns == .configured })
        let first = try #require(rig.store.keys.first), row = try #require(rig.table.rows.first)
        switch how {
        case .finished: break
        // Another program changes the entry, so the helper may not remove it.
        case .checking, .entryLeft: rig.store.foreignUpdate(first, to: .unreadable)
        case .guardLeft: rig.table.failRemove = [try #require(GuardRoute(prefix: row.prefix, loopbackIndex: row.interfaceIndex)): .refused]
        }
        _ = withdraw(rig)
        switch how {
        case .finished: #expect(await eventually { rig.status(a)?.network?.dns == .failed && rig.store.keys.isEmpty && rig.table.rows.isEmpty })
        case .checking: #expect(await eventually { rig.status(a)?.network?.dns != .configured })
        case .entryLeft:
            #expect(await eventually { rig.status(a)?.network?.dns != .configured })
            // Past the last check.
            rig.clockOffset.set(.seconds(6))
            #expect(await eventually { rig.status(a)?.network?.dns == .failedCleanupPending })
        case .guardLeft: #expect(await eventually { rig.status(a)?.network?.dns == .failedCleanupPending && rig.store.keys.isEmpty })
        }
        #expect(withdraw(rig) == ([.finished, .guardLeft].contains(how) ? .withdrawn : .cleaningUp))
        let left = rig.store.keys, b = try await startOther(rig, domain: "corp.test", entries: how == .guardLeft ? 0 : 1)
        #expect(rig.status(a)?.engineState == .up)
        let later = sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.network
        guard how == .finished else {
            #expect(later?.dnsHold == .namesHeld && rig.store.keys == left)
            return
        }
        let second = try #require(rig.store.keys.first)
        let entry = try ResolverEntry(servers: [address("203.0.113.153")], matchDomains: [DNSDomain(rawValue: "corp.test")!], interfaceName: nil)
        #expect(later?.dnsHold == nil && second != first && rig.store.value(second) == .entry(entry))
        // The first VPN's end takes nothing of the second one.
        _ = rig.fixture.stop(a, profileA, attempt(1))
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.store.value(second) == .entry(entry) && rig.table.rows.count == 1)
    }

    /// Distinct tunnel indices, and rows that go with their interface.
    private func twoProfiles(_ rig: DNSFixture) {
        let harness = rig.fixture.harness, interfaces = harness.interfaces, routes = harness.routes
        harness.presence.useDistinctIndices()
        harness.presence.answer { interfaces.isOpen($0) ? .present : .absent }
        interfaces.onClose = { if let index = FakeInterfacePresence.distinctIndex($0) { routes.purge(interfaceIndex: index) } }
    }

    /// Profile B, connected second, with its own DNS server and `domain`;
    /// `entries` are in the store afterwards, whoever has them.
    private func startOther(_ rig: DNSFixture, domain: String, entries: Int = 1) async throws -> CreatedLease {
        let b = try rig.fixture.lease(profileB, 2), gateway = address("192.0.2.77")
        guard case .success = rig.fixture.supervisor.start(try startRequest(b, profile: profileB, attempt: attempt(2), gateway: gateway),
                                                           connection: rig.fixture.connection, routeSlice: true) else { throw LeaseTestError.unexpectedBody }
        let runner = try #require(await rig.fixture.launchedRunner(1))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.201"), netmask: address("255.255.255.255")), ipv6: nil, mtu: 1_400,
            dnsServers: [address("203.0.113.153")], defaultDomain: nil, splitDNSDomains: [DNSDomain(rawValue: domain)!],
            ipv4SplitInclude: [prefix("203.0.113.128/25")], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: gateway, overflow: [])))
        #expect(await eventually { sliceStatus(rig.fixture, b, profile: profileB, attempt: 2)?.engineState == .up && rig.store.keys.count == entries })
        return b
    }

    @Test("a host route that is not proven gone ends the VPN", arguments: Kind.allCases)
    func routeLeft(kind: Kind) async throws {
        let rig = try DNSFixture()
        let (lease, _) = try await start(rig, kind)
        let digest = try waiting(rig, lease)
        rig.fixture.harness.routes.writtenThenTimedOut = [serverHost]
        #expect(approve(rig, lease, digest) == .starting)
        #expect(await eventually { rig.status(lease)?.engineState == .exited })
        #expect(rig.status(lease)?.exitReason == .networkApplyFailed && rig.status(lease)?.network?.dnsLastStart == nil)
        #expect(rig.store.keys.isEmpty && rig.table.rows.isEmpty)
    }
}
