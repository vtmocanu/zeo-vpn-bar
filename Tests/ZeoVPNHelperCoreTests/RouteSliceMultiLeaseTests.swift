import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M2 step 5: several route-slice engines through the supervisor at once.
// Doubles only, on the normal gate: each fake tunnel has its own index
// (1000 + unit), is present while open, and closing it purges its rows as
// the kernel does. The physical default is 192.0.2.1 on interface 4.
// Documentation addresses only.

#if ZEOVPN_ROUTE_SLICE
private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private typealias Route = LeaseJournalSnapshot.ProtectionRoute

private let defaultRoute = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1")), interfaceIndex: 4, scoped: false)
private let profileC = ProfileID(rawValue: "cccccccc-0000-4000-8000-00000000000c")!
private let resolver = "198.51.100.53"

/// A host protection through the physical default (or `via` on `index`).
private func hostProtection(_ host: String, via gateway: String = "192.0.2.1", index: UInt32 = 4) -> RouteRequest {
    RouteRequest(prefix: prefix(host + "/32"), gateway: .address(address(gateway)), interfaceIndex: index, scoped: false)
}

private func record(_ request: RouteRequest) -> Route {
    guard case .address(let gateway, let scope) = request.gateway else { fatalError("address next hops only") }
    return Route(destination: request.prefix.rawValue, gatewayKind: .address, gateway: gateway.rawValue, gatewayIndex: nil,
                 gatewayScope: scope, interfaceIndex: request.interfaceIndex, scoped: false, phase: .applied)
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func next() -> Int { lock.withLock { value += 1; return value } }
}

private final class Captured<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value?
    func set(_ value: Value) { lock.withLock { stored = value } }
    var value: Value? { lock.withLock { stored } }
}

/// Runs its action once, the next time the supervisor is about to publish
/// a connect apply (inside the network section).
private final class ProbeAction: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (() -> Void)?
    func set(_ action: @escaping () -> Void) { lock.withLock { self.action = action } }
    func run() { lock.withLock { defer { action = nil }; return action }?() }
}

/// One profile's engine in the rig: its lease, attempt and gateway.
private struct Member {
    let n: Int
    let lease: CreatedLease
    let profile: ProfileID
    let attempt: AttemptID
    let gateway: IPAddressLiteral
    let host: IPAddressLiteral
}

private final class MultiLeaseRig {
    let fixture: EngineFixture
    var routes: RouteTableDouble { fixture.harness.routes }
    var network: NetworkOwnership { fixture.supervisor.network }

    /// What the publication probe does, set once the members exist.
    let probe = ProbeAction()

    /// `repointsEnabled` nil keeps the production default.
    init(resolvers: [String] = [], repointsEnabled: Bool? = false, routeCheckInterval: Duration? = nil) throws {
        let probe = self.probe
        fixture = try EngineFixture(repointsEnabled: repointsEnabled, publicationProbe: { probe.run() },
                                    configure: { if let routeCheckInterval { $0.routeCheckInterval = routeCheckInterval } })
        fixture.harness.snapshot.resolvers = resolvers.map(address)
        try fixture.harness.routes.add(defaultRoute)
        let interfaces = fixture.harness.interfaces, table = fixture.harness.routes
        fixture.harness.presence.useDistinctIndices()
        fixture.harness.presence.answer { interfaces.isOpen($0) ? .present : .absent }
        interfaces.onClose = { name in
            if let index = FakeInterfacePresence.distinctIndex(name) { table.purge(interfaceIndex: index) }
        }
    }

    /// Gateway 203.0.113.n unless given, host address 192.0.2.(200 + n).
    func member(_ n: Int, _ profile: ProfileID, gateway: String? = nil) throws -> Member {
        .init(n: n, lease: try fixture.lease(profile, n), profile: profile, attempt: attempt(n),
              gateway: address(gateway ?? "203.0.113.\(n)"), host: address("192.0.2.\(200 + n)"))
    }

    func metadata(_ member: Member, v4: [String], v6: [String] = [], v6Excludes: [String] = []) throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: member.host, netmask: address("255.255.255.255")),
            ipv6: v6.isEmpty ? nil : IPv6Assignment(address: address("2001:db8:ffff::\(member.n)"), prefixLength: 64),
            mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: v4.map(prefix), ipv4SplitExclude: [], ipv6SplitInclude: v6.map(prefix), ipv6SplitExclude: v6Excludes.map(prefix),
            gatewayAddress: member.gateway, overflow: [])
    }

    private(set) var runners: [LeaseID: FakeRunner] = [:]

    /// Starts the member's slice engine and pushes `up` without waiting for
    /// the apply.
    @discardableResult
    func start(_ member: Member, v4: [String], v6: [String] = [], v6Excludes: [String] = [], leftOut: [String] = []) async throws -> FakeRunner {
        let index = fixture.harness.processes.launches.count
        guard case .success = fixture.supervisor.start(
            try startRequest(member.lease, profile: member.profile, attempt: member.attempt, gateway: member.gateway, leftOut: leftOut),
            connection: fixture.connection, routeSlice: true) else { throw LeaseTestError.unexpectedBody }
        let runner = try #require(await fixture.launchedRunner(index))
        runners[member.lease.leaseID] = runner
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(member, v4: v4, v6: v6, v6Excludes: v6Excludes)))
        return runner
    }

    /// As `start`, then waits until the engine is up or exited.
    @discardableResult
    func connect(_ member: Member, v4: [String], v6: [String] = [], v6Excludes: [String] = [],
                 leftOut: [String] = []) async throws -> EngineStatusResult? {
        try await start(member, v4: v4, v6: v6, v6Excludes: v6Excludes, leftOut: leftOut)
        _ = await eventually { [.up, .exited].contains(status(member)?.engineState) }
        return status(member)
    }

    func status(_ member: Member) -> EngineStatusResult? {
        let answer = member.lease.capabilityBytes.withUnsafeBytes {
            fixture.supervisor.status(profileID: member.profile, leaseID: member.lease.leaseID, attemptID: member.attempt,
                                      capability: $0, routeSliceSession: true)
        }
        guard case .success(let status) = answer else { return nil }
        return status
    }

    /// Stops the member and waits until its engine has exited (its release
    /// ran in that teardown).
    func disconnect(_ member: Member) async {
        _ = fixture.stop(member.lease, member.profile, member.attempt)
        _ = await eventually { status(member)?.engineState == .exited }
    }

    /// The member's tunnel index, from its journaled unit.
    func tunnel(_ member: Member) throws -> UInt32 {
        let unit = try #require(try fixture.journalEngine(member.lease)?.interfaceUnit)
        return 1_000 + UInt32(unit)
    }

    func link(_ text: String, _ member: Member) throws -> RouteRequest {
        let index = try tunnel(member)
        return RouteRequest(prefix: prefix(text), gateway: .link(index: index), interfaceIndex: index, scoped: false)
    }

    func journaled(_ member: Member) throws -> [Route] { try fixture.journalEngine(member.lease)?.network?.protectionRoutes ?? [] }

    var adds: [RouteRequest] { routes.operations.compactMap { if case .add(let request) = $0 { request } else { nil } } }
    var deletes: [RouteRequest] { routes.operations.compactMap { if case .delete(let request) = $0 { request } else { nil } } }
    var health: HelperMode { fixture.coordinator.currentHealth().mode }
}

@Suite("Route slice M2: several engines through the supervisor")
struct RouteSliceMultiLeaseTests {
    @Test("two engines are up at once on their own tunnels; B skips A's prefix as owned by A's profile and never adds it")
    func twoEnginesOwnerSkip() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        let bStatus = try #require(try await rig.connect(b, v4: ["198.51.100.0/25", "198.51.100.128/25"]))
        #expect(rig.status(a)?.engineState == .up && bStatus.engineState == .up)
        let aRoute = try rig.link("198.51.100.0/25", a), bRoute = try rig.link("198.51.100.128/25", b)
        #expect(try rig.tunnel(a) != rig.tunnel(b))
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: aRoute)) && rig.routes.rows.contains(RouteTableDouble.row(for: bRoute)))
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/25", b)))
        let report = try #require(bStatus.network)
        #expect(report.installedRouteCount == 1 && report.skipped == [.owned(prefix("198.51.100.0/25"), by: profileA)])
        #expect(report.failure == nil)
        let table = rig.network.snapshot
        #expect(table.leases.map(\.leaseID) == [a.lease.leaseID, b.lease.leaseID])
        #expect(table.view.tunnelRoutes == [.init(owner: a.lease.leaseID, route: aRoute), .init(owner: b.lease.leaseID, route: bRoute)])
        #expect(rig.health == .active)

        // Both leave; no row of either remains, and the journal is engine-free.
        await rig.disconnect(b)
        await rig.disconnect(a)
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == nil && (try? rig.fixture.journalEngine(b.lease)) == nil })
        #expect(rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
        #expect(rig.network.snapshot.view == .empty && rig.health == .active)
    }

    @Test("a resolver both leases cover is protected once under the earlier lease, moved to B when A leaves, deleted when B leaves")
    func sharedResolverProtection() async throws {
        let rig = try MultiLeaseRig(resolvers: [resolver])
        let protection = hostProtection(resolver)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        let bStatus = try #require(try await rig.connect(b, v4: ["198.51.100.0/25"]))
        #expect(bStatus.engineState == .up)
        #expect(rig.adds.filter { $0 == protection }.count == 1)
        #expect(try rig.journaled(a) == [record(protection)] && rig.journaled(b).isEmpty)
        #expect(rig.network.snapshot.view.protections == [.init(holder: a.lease.leaseID, record: record(protection),
                                                                 references: [a.lease.leaseID, b.lease.leaseID])])
        // B shares it: no protection of its own installed or retained.
        #expect(bStatus.network?.protectionRouteCount == 0 && bStatus.network?.retainedProtectionCount == 0)
        #expect(rig.status(a)?.network?.protectionRouteCount == 1)

        // A leaves: the record moves to B in the journal; the row is never deleted or re-added.
        await rig.disconnect(a)
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == nil })
        #expect(try rig.journaled(b) == [record(protection)])
        #expect(!rig.deletes.contains(protection) && rig.adds.filter { $0 == protection }.count == 1)
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: protection)))
        #expect(rig.status(b)?.engineState == .up && rig.status(b)?.network?.retainedProtectionCount == 1)

        // B leaves: nobody needs it any more.
        await rig.disconnect(b)
        #expect(await eventually { (try? rig.fixture.journalEngine(b.lease)) == nil })
        #expect(rig.deletes.contains(protection) && !rig.routes.rows.contains(RouteTableDouble.row(for: protection)))
        #expect(rig.health == .active)
    }

    @Test("B's routes covering A's gateway journal its protection under A; B's failed apply removes only that unneeded record")
    func protectionUnderAnotherHolder() async throws {
        let rig = try MultiLeaseRig()
        let gatewayProtection = hostProtection("203.0.113.1")
        // B's and C's gateways sit outside the include that covers A's.
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB, gateway: "203.0.113.200")
        let c = try rig.member(3, profileC, gateway: "203.0.113.201")
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        // B's include covers A's gateway: the protection goes first, under A (the gateway's owner).
        let bStatus = try #require(try await rig.connect(b, v4: ["203.0.113.0/26"]))
        #expect(bStatus.engineState == .up)
        #expect(try rig.journaled(a) == [record(gatewayProtection)] && rig.journaled(b).isEmpty)
        let bRoute = try rig.link("203.0.113.0/26", b)
        #expect(rig.adds.suffix(2) == [gatewayProtection, bRoute])
        #expect(bStatus.network?.protectionRouteCount == 1 && bStatus.network?.retainedProtectionCount == 0)
        await rig.disconnect(b)
        #expect(await eventually { (try? rig.fixture.journalEngine(b.lease)) == nil })
        // B gone: A's gateway is uncovered, so A's record is cleaned; A stays up.
        #expect(try rig.journaled(a).isEmpty && rig.deletes.contains(gatewayProtection))
        #expect(rig.status(a)?.engineState == .up && rig.health == .active)

        // C's apply fails after the protection under A was verified: C's release removes it.
        for unit in LeaseJournalSnapshot.interfaceUnits.prefix(8) {
            let index = 1_000 + UInt32(unit)
            rig.routes.failures[.add(RouteRequest(prefix: prefix("203.0.113.0/26"), gateway: .link(index: index), interfaceIndex: index,
                                                  scoped: false))] = .unavailable(errno: EPERM)
        }
        try await rig.connect(c, v4: ["203.0.113.0/26"])
        #expect(await eventually { rig.status(c)?.exitReason == .networkApplyFailed })
        #expect(await eventually { (try? rig.fixture.journalEngine(c.lease)) == nil })
        #expect(try rig.journaled(a).isEmpty && rig.deletes.filter { $0 == gatewayProtection }.count == 2)
        #expect(!rig.routes.rows.contains(RouteTableDouble.row(for: gatewayProtection)))
        #expect(rig.status(a)?.engineState == .up && rig.health == .active)
        #expect(rig.network.snapshot.view.protections.isEmpty)
    }

    @Test("release then takeover: A's interface goes, then B adds the freed prefix on its tunnel and its report drops the owner skip")
    func takeoverRefreshesReport() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        let before = try #require(try await rig.connect(b, v4: ["198.51.100.0/24", "203.0.113.128/25"])?.network)
        #expect(before.skipped == [.owned(prefix("198.51.100.0/24"), by: profileA)] && before.installedRouteCount == 1)
        let aRoute = try rig.link("198.51.100.0/24", a), bTaken = try rig.link("198.51.100.0/24", b)
        // The add happens only once A's row is gone with its interface.
        let rowsAtAdd = Captured<[KernelRoute]>()
        let table = rig.routes
        rig.routes.onAdd = { request in if request == bTaken { rowsAtAdd.set(table.rows) } }
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.network?.skipped.isEmpty == true })
        #expect(rowsAtAdd.value.map { !$0.contains(RouteTableDouble.row(for: aRoute)) } == true)
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: bTaken)))
        let after = try #require(rig.status(b)?.network)
        #expect(after.installedRouteCount == 2 && after.failure == nil && rig.status(b)?.engineState == .up)
        #expect(rig.network.snapshot.view.tunnelRoutes.map(\.owner) == [b.lease.leaseID, b.lease.leaseID])
        #expect(rig.health == .active)
        await rig.disconnect(b)
        #expect(rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
    }

    @Test("a failed takeover keeps B connected: the prefix stays unrouted, skipped as takeoverFailed (no longer used by A), with a takeover failure")
    func takeoverFailureKeepsLeaseUp() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        try await rig.connect(b, v4: ["198.51.100.0/24", "203.0.113.128/25"])
        let bTaken = try rig.link("198.51.100.0/24", b)
        rig.routes.failures[.add(bTaken)] = .unavailable(errno: EPERM)
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.network?.failure == .takeoverFailed })
        let report = try #require(rig.status(b)?.network)
        #expect(rig.status(b)?.engineState == .up && rig.status(b)?.exitReason == nil)
        #expect(report.installedRouteCount == 1 && report.skipped == [.init(prefix: prefix("198.51.100.0/24"), reason: .takeoverFailed)])
        #expect(!rig.routes.rows.contains(RouteTableDouble.row(for: bTaken)))
        // The unresolved write keeps cleanup pending (fail closed); B is not ended.
        #expect(rig.health == .quiescing)
    }

    @Test("a takeover at the per-lease cap skips the freed prefix as overCap and keeps B connected with every installed route")
    func takeoverAtCap() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        // Ten host excludes spread over one IPv6 include leave more fragments than the 512 cap.
        let excludes = (1...10).map { "2001:db8:1:\(String($0, radix: 16))::1/128" }
        let before = try #require(try await rig.connect(b, v4: ["198.51.100.0/24"], v6: ["2001:db8:1::/48"], v6Excludes: excludes)?.network)
        #expect(before.installedRouteCount == UInt16(RouteSlicePlan.maximumTunnelRoutes))
        #expect(before.skipped.contains(.owned(prefix("198.51.100.0/24"), by: profileA)) || before.skippedOverflow > 0)
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.network?.skipped.contains(where: { $0.reason == .ownedByOtherProfile }) == false })
        let after = try #require(rig.status(b)?.network)
        #expect(after.installedRouteCount == UInt16(RouteSlicePlan.maximumTunnelRoutes) && after.failure == nil)
        #expect(after.skipped.contains(.init(prefix: prefix("198.51.100.0/24"), reason: .overCap)))
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/24", b)))
        #expect(rig.status(b)?.engineState == .up && rig.health == .active)
    }

    @Test("three leases with one prefix: the earliest remaining takes it over in connection order, and the next names the new owner")
    func threeLeaseOrder() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB), c = try rig.member(3, profileC)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        try await rig.connect(b, v4: ["198.51.100.0/24", "203.0.113.64/26"])
        try await rig.connect(c, v4: ["198.51.100.0/24", "203.0.113.128/26"])
        #expect(rig.status(c)?.network?.skipped == [.owned(prefix("198.51.100.0/24"), by: profileA)])
        await rig.disconnect(a)
        #expect(await eventually { rig.status(c)?.network?.skipped == [.owned(prefix("198.51.100.0/24"), by: profileB)] })
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link("198.51.100.0/24", b))))
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/24", c)))
        #expect(rig.status(b)?.network?.skipped.isEmpty == true)
        await rig.disconnect(b)
        #expect(await eventually { rig.status(c)?.network?.skipped.isEmpty == true })
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link("198.51.100.0/24", c))))
        #expect(rig.status(c)?.network?.installedRouteCount == 2 && rig.health == .active)
    }

    @Test("by default (IPv4, same gateway kind, unscoped), B's connect re-points A's resolver protection in place before B's tunnel route")
    func repointThroughSupervisor() async throws {
        #expect(EngineSupervisor(environment: EngineHarness().environment()).network.repointsEnabled)
        let rig = try MultiLeaseRig(resolvers: [resolver], repointsEnabled: nil)
        #expect(rig.network.repointsEnabled)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        #expect(try rig.journaled(a) == [record(hostProtection(resolver))])
        // The physical default moves to 192.0.2.254 on interface 5 (same gateway kind).
        try rig.routes.delete(defaultRoute)
        try rig.routes.add(RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.254")), interfaceIndex: 5, scoped: false))
        let mark = rig.routes.operations.count
        let bStatus = try await rig.connect(b, v4: ["198.51.100.0/25"])
        #expect(bStatus?.engineState == .up)
        let target = hostProtection(resolver, via: "192.0.2.254", index: 5)
        let writes = rig.routes.operations.dropFirst(mark).filter {
            switch $0 { case .add, .change, .delete: true; case .get, .routes: false }
        }
        #expect(Array(writes) == [.change(target), .add(try rig.link("198.51.100.0/25", b))])
        #expect(try rig.journaled(a) == [record(target)])
        #expect(rig.network.snapshot.view.protections.map(\.record) == [record(target)])
        #expect(rig.health == .active)
    }

    @Test("by default an IPv6 protection needing a re-point is not re-pointed: B's connect fails as with re-pointing off, nothing changed")
    func ipv6RepointStaysOff() async throws {
        let v6Resolver = "2001:db8:5::53"
        let rig = try MultiLeaseRig(resolvers: [v6Resolver], repointsEnabled: nil)
        let v6Default = RouteRequest(prefix: prefix("::/0"), gateway: .address(address("2001:db8:fffe::1")), interfaceIndex: 4, scoped: false)
        try rig.routes.add(v6Default)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: [], v6: ["2001:db8:5::/64"])
        #expect(rig.status(a)?.engineState == .up)
        let held = try rig.journaled(a)
        #expect(held.map(\.destination) == [v6Resolver + "/128"])
        // The IPv6 physical default moves (same gateway kind).
        try rig.routes.delete(v6Default)
        try rig.routes.add(RouteRequest(prefix: prefix("::/0"), gateway: .address(address("2001:db8:fffe::2")), interfaceIndex: 5, scoped: false))
        let mark = rig.routes.operations.count
        try await rig.connect(b, v4: [], v6: ["2001:db8:5::/80"])
        #expect(await eventually { rig.status(b)?.exitReason == .networkApplyFailed })
        #expect(!rig.routes.operations.dropFirst(mark).contains { if case .change = $0 { true } else { false } })
        #expect(try rig.journaled(a) == held && rig.status(a)?.engineState == .up)
    }

    @Test("B's protection intent under A whose add fails stays journaled under A, A pending: clearing B does not reopen admission")
    func crossHolderIntentKeepsHolderPending() async throws {
        let rig = try MultiLeaseRig()
        let gatewayProtection = hostProtection("203.0.113.1")
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB, gateway: "203.0.113.200")
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        rig.routes.failures[.add(gatewayProtection)] = .unavailable(errno: EPERM)
        try await rig.connect(b, v4: ["203.0.113.0/26"])
        #expect(await eventually { rig.status(b)?.exitReason == .networkApplyFailed })
        #expect(await eventually { (try? rig.fixture.journalEngine(b.lease)) == nil })
        // The unresolved record is A's, left intent; nothing deleted it.
        let held = try rig.journaled(a)
        #expect(held.count == 1 && held.first?.phase == .intent && held.first?.destination == "203.0.113.1/32")
        #expect(!rig.deletes.contains(gatewayProtection))
        #expect(rig.health == .quiescing && rig.status(a)?.engineState == .up)
        let c = try rig.member(3, profileC)
        #expect(failureCode(rig.fixture.supervisor.start(try startRequest(c.lease, profile: c.profile, attempt: c.attempt, gateway: c.gateway),
                                                          connection: rig.fixture.connection, routeSlice: true)) == .quiescing)
    }

    @Test("live drift: B's installed route covers a shared protection gone from the kernel; the takeover adds nothing, B up, failed, pending")
    func takeoverRechecksKernel() async throws {
        let rig = try MultiLeaseRig(resolvers: [resolver])
        let protection = hostProtection(resolver)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        // B shares A's resolver protection through its /25; A owns the /24.
        try await rig.connect(b, v4: ["198.51.100.0/24", "198.51.100.0/25"])
        #expect(rig.status(b)?.network?.skipped == [.owned(prefix("198.51.100.0/24"), by: profileA)])
        try rig.routes.delete(protection)
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.network?.failure == .takeoverFailed })
        let report = try #require(rig.status(b)?.network)
        #expect(report.skipped == [.init(prefix: prefix("198.51.100.0/24"), reason: .takeoverFailed)] && report.installedRouteCount == 1)
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/24", b)))
        #expect(rig.status(b)?.engineState == .up)
        // B's /25 still covers the resolver: B stays cleanup pending, so admission is closed.
        #expect(rig.health == .quiescing)
    }

    @Test("confirmed drift in B's takeover stops the release: C, later in order, adds nothing, the release is not clean, C's report fails")
    func driftStopsLaterTakeovers() async throws {
        let rig = try MultiLeaseRig(resolvers: [resolver])
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB), c = try rig.member(3, profileC)
        try await rig.connect(a, v4: ["198.51.100.0/24", "203.0.113.128/25"])
        // B shares A's resolver protection through its /25; C waits for A's other prefix.
        try await rig.connect(b, v4: ["198.51.100.0/24", "198.51.100.0/25"])
        try await rig.connect(c, v4: ["203.0.113.128/25"])
        #expect(rig.status(c)?.network?.skipped == [.owned(prefix("203.0.113.128/25"), by: profileA)])
        try rig.routes.delete(hostProtection(resolver))
        await rig.disconnect(a)
        #expect(await eventually { rig.status(c)?.network?.failure == .takeoverFailed })
        #expect(rig.status(c)?.network?.skipped == [.init(prefix: prefix("203.0.113.128/25"), reason: .takeoverFailed)])
        #expect(rig.status(b)?.network?.failure == .takeoverFailed)
        let cTaken = try rig.link("203.0.113.128/25", c), bTaken = try rig.link("198.51.100.0/24", b)
        #expect(!rig.adds.contains(cTaken) && !rig.adds.contains(bTaken))
        // Not clean: A's record is kept, cleanup pending; B and C stay up.
        #expect(try rig.fixture.journalEngine(a.lease) != nil)
        #expect(rig.health == .quiescing && rig.status(b)?.engineState == .up && rig.status(c)?.engineState == .up)
    }

    @Test("a shared protection that vanishes while the takeover installs a new one stops it before any tunnel addition")
    func recheckBeforeTunnelAdditions() async throws {
        let second = "203.0.113.53"
        let rig = try MultiLeaseRig(resolvers: [resolver, second])
        let shared = hostProtection(resolver), installed = hostProtection(second)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24", "203.0.113.0/24"])
        // B shares the first resolver's protection; A's /24 holds the second resolver's cover.
        try await rig.connect(b, v4: ["198.51.100.0/25", "203.0.113.0/24"])
        #expect(rig.status(b)?.network?.skipped == [.owned(prefix("203.0.113.0/24"), by: profileA)])
        let table = rig.routes
        // The takeover installs the second resolver's protection anew; during
        // that add the shared one disappears from the kernel.
        let mark = rig.routes.operations.count
        let armed = Counter()
        table.onAdd = { request in if request == installed, armed.next() == 1 { try? table.delete(shared) } }
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.network?.failure == .takeoverFailed })
        let writes = rig.routes.operations.dropFirst(mark).compactMap { if case .add(let request) = $0 { request } else { nil } }
        let bTaken = try rig.link("203.0.113.0/24", b)
        #expect(writes.contains(installed) && !writes.contains(bTaken))
        // The verified install stays owned and journaled; B's /25 still covers the vanished one: pending.
        #expect(try rig.journaled(b).map(\.destination).contains(second + "/32"))
        #expect(rig.status(b)?.engineState == .up && rig.health == .quiescing)
    }

    @Test("a reused foreign host route that turns reject after the release planned is refused before any takeover write")
    func reusedForeignHostTurnsReject() async throws {
        let rig = try MultiLeaseRig(resolvers: [resolver])
        // A foreign host route already carries the resolver on the physical path.
        let foreignHost = hostProtection(resolver)
        try rig.routes.add(foreignHost)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        #expect(rig.status(a)?.network?.reusedHostRouteCount == 1 && rig.status(a)?.network?.protectionRouteCount == 0)
        try await rig.connect(b, v4: ["198.51.100.0/24", "203.0.113.128/25"])
        // After A's interface goes, the release plan reads two dumps (IPv4,
        // IPv6); the foreign row turns reject before the takeover's recheck.
        let table = rig.routes, dumps = Counter()
        let normal = RouteTableDouble.row(for: foreignHost)
        let reject = KernelRoute(prefix: normal.prefix, gateway: normal.gateway, interfaceIndex: normal.interfaceIndex,
                                 flags: normal.flags | UInt32(RTF_REJECT))
        let interfaces = rig.fixture.harness.interfaces, aName = "utun\(try rig.tunnel(a) - 1_000)"
        table.onRoutes = { if !interfaces.isOpen(aName), dumps.next() == 3 { table.replace(normal, with: reject) } }
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.network?.failure == .takeoverFailed })
        #expect(table.rows.contains(reject))
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/24", b)))
        #expect(rig.status(b)?.network?.skipped == [.init(prefix: prefix("198.51.100.0/24"), reason: .takeoverFailed)])
        // Only the proposed addition needed it: refused, not pending.
        #expect(rig.status(b)?.engineState == .up && rig.health == .active)
    }

    @Test("a publication refused at the boundary keeps the lease connecting: the owner's release then adds nothing for it")
    func refusedPublicationNotTakeoverEligible() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        let fixture = rig.fixture, ledger = rig.fixture.coordinator, network = rig.network, released = a.lease.leaseID
        rig.probe.set {
            // Inside B's apply transaction, right before publication: B is
            // stopped, A is stopped, and A's release runs to completion right
            // after B's transaction leaves the section.
            _ = fixture.stop(b.lease, b.profile, b.attempt)
            _ = fixture.stop(a.lease, a.profile, a.attempt)
            network.runOnceAfterNextTransaction {
                let deadline = ContinuousClock.now.advanced(by: .seconds(5))
                while ledger.journaledAttempt(leaseID: released) != nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            }
        }
        try await rig.start(b, v4: ["198.51.100.0/24", "203.0.113.128/25"])
        // Never published up: it ends with the stop recorded beside its report.
        #expect(await eventually { rig.status(b)?.engineState == .exited })
        #expect(rig.status(b)?.network?.failure == .stopped && rig.status(b)?.network?.installedRouteCount == 1)
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == nil && (try? rig.fixture.journalEngine(b.lease)) == nil })
        // Only A ever added the /24; B's verified route was tracked and released.
        #expect(rig.adds.filter { $0.prefix == prefix("198.51.100.0/24") }.count == 1)
        #expect(rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
        #expect(rig.network.snapshot.view == .empty && rig.health == .active)
    }

    @Test("the takeover recheck: a shared protection needed only by proposed additions refuses; one an installed route covers is drift")
    func takeoverCheckCoverage() throws {
        let owner = syntheticLeaseID(40)
        let shared = hostProtection(resolver)
        let cover = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .link(index: 1_300), interfaceIndex: 1_300, scoped: false)
        let record = record(shared)
        let cross = RouteSlicePlan.CrossLeasePlan(
            skipped: [], newProtections: [], sharedProtections: [.init(record: record, holder: owner, references: [owner])], repoints: [],
            unprotectedOtherRoutes: [], routeCount: 1, helperRouteCount: 2)
        let plan = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                                       dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, crossLease: cross)
        let base = [RouteTableDouble.row(for: defaultRoute)]
        func check(_ rows: [KernelRoute], covering: Bool) -> NetworkOwnership.TakeoverCheck {
            NetworkOwnership.takeoverCheck(plan, installed: [], tunnelRoutes: covering ? [.init(owner: owner, route: cover)] : [],
                                           rows: rows, helperTunnels: [1_300], journaled: [shared])
        }
        #expect(check(base + [RouteTableDouble.row(for: shared)], covering: true) == .holds)
        #expect(check(base, covering: false) == .refuse)
        #expect(check(base + [RouteTableDouble.row(for: cover)], covering: true) == .drift([owner]))
        // A covering entry whose row is gone is no live coverage.
        #expect(check(base, covering: true) == .refuse)
    }

    @Test("the takeover recheck reuses a foreign host only while the planner would select it: reject, blackhole and down rows refuse")
    func takeoverCheckForeignHost() throws {
        let host = hostProtection(resolver)
        let plan = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [address(resolver)], skipped: [],
                                       dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, crossLease: nil)
        let normal = RouteTableDouble.row(for: host)
        func with(_ flags: UInt32) -> KernelRoute {
            KernelRoute(prefix: normal.prefix, gateway: normal.gateway, interfaceIndex: normal.interfaceIndex, flags: flags)
        }
        func check(_ row: KernelRoute?, journaled: [RouteRequest] = []) -> NetworkOwnership.TakeoverCheck {
            NetworkOwnership.takeoverCheck(plan, installed: [], tunnelRoutes: [], rows: [RouteTableDouble.row(for: defaultRoute)] + [row].compactMap { $0 },
                                           helperTunnels: [], journaled: journaled)
        }
        #expect(check(normal) == .holds)
        #expect(check(with(normal.flags | UInt32(RTF_REJECT))) == .refuse)
        #expect(check(with(normal.flags | UInt32(RTF_BLACKHOLE))) == .refuse)
        #expect(check(with(normal.flags & ~UInt32(RTF_UP))) == .refuse)
        #expect(check(nil) == .refuse)
        // A competing unscoped row at the key on a helper tunnel: not unique, refused
        // (filtering helper rows first would hide it).
        let competing = KernelRoute(prefix: normal.prefix, gateway: .link(index: 1_300), interfaceIndex: 1_300, flags: UInt32(RTF_UP | RTF_HOST))
        #expect(NetworkOwnership.takeoverCheck(plan, installed: [], tunnelRoutes: [],
                                               rows: [RouteTableDouble.row(for: defaultRoute), normal, competing],
                                               helperTunnels: [1_300], journaled: []) == .refuse)
        // A row that is a journaled helper protection is not a foreign host.
        #expect(check(normal, journaled: [host]) == .refuse)
    }

    @Test("a release waiting while B's apply holds the section cannot slip in before B's report: the takeover refresh lands")
    func initialReportAtomicWithEligibility() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        let gate = Gate()
        rig.routes.onAdd = { request in if request.prefix == prefix("203.0.113.128/25") { gate.wait() } }
        try await rig.start(b, v4: ["198.51.100.0/24", "203.0.113.128/25"])
        #expect(await eventually { gate.hasWaiter })
        // Right after B's transaction leaves the section (before its
        // `withSection` returns), A's release runs to completion: the window
        // in which an unpublished report would drop the takeover.
        let ledger = rig.fixture.coordinator, released = a.lease.leaseID
        rig.network.runOnceAfterNextTransaction {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while ledger.journaledAttempt(leaseID: released) != nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        }
        _ = rig.fixture.stop(a.lease, a.profile, a.attempt)
        #expect(await eventually { rig.network.waitingCount >= 1 })
        gate.release()
        #expect(await eventually { rig.status(b)?.network?.skipped.isEmpty == true && rig.status(b)?.network?.installedRouteCount == 2 })
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link("198.51.100.0/24", b))))
        #expect(rig.status(b)?.engineState == .up && rig.health == .active)
    }

    @Test("a reconnect publishes up inside the section and keeps the current report: never an older one over a takeover's refresh")
    func reconnectKeepsRefreshedReport() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        let includes = ["198.51.100.0/24", "203.0.113.128/25"]
        try await rig.connect(b, v4: includes)
        let runner = try #require(rig.runners[b.lease.leaseID])
        let gate = Gate()
        let network = rig.network
        Thread { _ = network.withSection { _ in gate.wait() } }.start()
        #expect(await eventually { gate.hasWaiter })
        runner.push(.reconnecting)
        runner.push(.metadata(try rig.metadata(b, v4: includes)))
        #expect(await eventually { rig.network.waitingCount >= 1 })
        // Held out of the section, the reconnect is not up yet.
        try await Task.sleep(for: .milliseconds(50))
        #expect(rig.status(b)?.engineState == .reconnecting)
        _ = rig.fixture.stop(a.lease, a.profile, a.attempt)
        #expect(await eventually { rig.network.waitingCount >= 2 })
        gate.release()
        #expect(await eventually { rig.status(b)?.engineState == .up && rig.status(b)?.network?.installedRouteCount == 2 })
        #expect(rig.status(b)?.network?.skipped.isEmpty == true)
        // A later reconnect still keeps the refreshed report.
        runner.push(.reconnecting)
        runner.push(.metadata(try rig.metadata(b, v4: includes)))
        #expect(await eventually { rig.status(b)?.engineState == .up })
        #expect(rig.status(b)?.network?.installedRouteCount == 2 && rig.status(b)?.network?.skipped.isEmpty == true)
    }

    @Test("the cumulative protection count is clamped at the wire bound, so an over-bound count never loses the report")
    func protectionCountClamped() throws {
        let plan = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                                       dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, crossLease: nil)
        let bound = EngineNetworkReport.maximumCount
        for (count, shown) in [(bound - 1, bound - 1), (bound, bound), (bound + 1, bound), (10 * bound, bound)] {
            let report = RouteSliceApplier.Report(plan: plan, installed: [], foreignRoutes: [], installedProtectionCount: count)
            let wire = try #require(EngineSupervisor.networkReport(report, failure: nil, metadata: try metadata(), retained: 0))
            #expect(Int(wire.protectionRouteCount) == shown)
        }
    }
}

@Suite("Route slice: a connected attempt's split routes are read back", .timeLimit(.minutes(1)))
struct RouteStandingTests {
    private let interval = Duration.milliseconds(40)

    /// Waits until `count` more dumps ran, so checks certainly happened.
    private func checks(_ rig: MultiLeaseRig, _ count: Int) async -> Bool {
        let before = rig.routes.operations.filter { $0 == .routes }.count
        return await eventually { rig.routes.operations.filter { $0 == .routes }.count >= before + count }
    }

    @Test("a removed route ends that attempt with routesLost and a clean teardown; the other VPN stays up; nothing is re-added")
    func removedRoute() async throws {
        let rig = try MultiLeaseRig(routeCheckInterval: interval)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        try await rig.connect(b, v4: ["198.51.100.128/25"])
        #expect(await checks(rig, 6))
        #expect(rig.status(a)?.engineState == .up && rig.status(b)?.engineState == .up)
        let lost = try rig.link("198.51.100.0/25", a), adds = rig.adds.count
        rig.routes.drop(RouteTableDouble.row(for: lost))
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.exitReason == .networkApplyFailed && rig.status(a)?.network?.failure == .routesLost)
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == .some(nil) })
        #expect(await checks(rig, 4))
        #expect(rig.status(b)?.engineState == .up && rig.status(b)?.network?.failure == nil)
        #expect(rig.adds.count == adds && rig.health == .active)
        await rig.disconnect(b)
        #expect(rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
    }

    @Test("a replaced route, and one lost in the other address family, end the attempt")
    func replacedRoute() async throws {
        for family in ["198.51.100.0/25", "2001:db8:1::/48"] {
            let rig = try MultiLeaseRig(routeCheckInterval: interval)
            let a = try rig.member(1, profileA)
            try await rig.connect(a, v4: ["198.51.100.0/25"], v6: ["2001:db8:1::/48"])
            let row = RouteTableDouble.row(for: try rig.link(family, a))
            rig.routes.replace(row, with: KernelRoute(prefix: row.prefix, gateway: .link(index: 4), interfaceIndex: 4, flags: row.flags))
            #expect(await eventually { rig.status(a)?.engineState == .exited })
            #expect(rig.status(a)?.network?.failure == .routesLost)
        }
    }

    @Test("a route taken over from a released VPN is checked too")
    func takenOverRoute() async throws {
        let rig = try MultiLeaseRig(routeCheckInterval: interval)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        try await rig.connect(b, v4: ["198.51.100.0/24", "203.0.113.128/25"])
        await rig.disconnect(a)
        let taken = RouteTableDouble.row(for: try rig.link("198.51.100.0/24", b))
        #expect(await eventually { rig.routes.rows.contains(taken) })
        #expect(await checks(rig, 4))
        #expect(rig.status(b)?.engineState == .up)
        rig.routes.drop(taken)
        #expect(await eventually { rig.status(b)?.engineState == .exited })
        #expect(rig.status(b)?.network?.failure == .routesLost)
    }

    @Test("a table that stays unreadable ends the attempt as routesUnverified, never as lost")
    func unreadable() async throws {
        let rig = try MultiLeaseRig(routeCheckInterval: interval)
        let a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        rig.routes.failures[.routes] = .timedOut
        #expect(await eventually { rig.status(a)?.exitReason == .networkApplyFailed })
        #expect(rig.status(a)?.network?.failure == .routesUnverified)
    }

    @Test("counting: a loss at once, unreadable twice in a row, and a readable check or a reconnect starts over")
    func counting() throws {
        func engine() throws -> SupervisedEngine {
            let rig = try MultiLeaseRig(), a = try rig.member(1, profileA)
            let engine = SupervisedEngine(leaseID: a.lease.leaseID, profileID: a.profile, attemptID: a.attempt, connection: rig.fixture.connection,
                                          gatewayAddress: a.gateway,
                                          handoff: EngineStartHandoff(try startRequest(a.lease, profile: a.profile, attempt: a.attempt, gateway: a.gateway)),
                                          routeSlice: true)
            engine.markUp(metadata: try rig.metadata(a, v4: ["198.51.100.0/25"]))
            return engine
        }
        func outcome(_ engine: SupervisedEngine) -> (failure: RouteSliceApplier.Failure?, reason: EngineExitReason?) {
            engine.markExited()
            return (engine.networkFacts.failure, engine.status()?.exitReason)
        }
        let lost = try engine()
        #expect(lost.routeCheck == .due && !lost.claimEnd(after: .standing) && lost.claimEnd(after: .lost))
        // Claimed once: the cause and the reason stand, and no later check or stop changes them.
        #expect(lost.routeCheck == .over && !lost.claimEnd(after: .lost))
        _ = lost.requestStop(nil)
        #expect(outcome(lost) == (.routesLost, .networkApplyFailed))

        let unread = try engine()
        #expect(!unread.claimEnd(after: .unreadable) && !unread.claimEnd(after: .standing) && !unread.claimEnd(after: .unreadable))
        // Before the reconnect and after it never add up; nothing counts during it.
        unread.markReconnecting()
        #expect(unread.routeCheck == .skipped && !unread.claimEnd(after: .lost) && !unread.claimEnd(after: .unreadable))
        #expect(unread.networkFacts.failure == nil && !unread.hasDecidedOutcome)
        unread.markUp(metadata: try metadata())
        #expect(!unread.claimEnd(after: .unreadable) && unread.claimEnd(after: .unreadable))
        #expect(outcome(unread) == (.routesUnverified, .networkApplyFailed))

        // A stop or an outcome that came between the read and the claim wins:
        // no cause is attached and nothing is claimed.
        let decided = try engine()
        decided.decide(.engineExited)
        #expect(decided.routeCheck == .over && !decided.claimEnd(after: .lost) && outcome(decided) == (nil, .engineExited))
        let stopped = try engine()
        _ = stopped.requestStop(nil)
        #expect(stopped.routeCheck == .over && !stopped.claimEnd(after: .lost) && outcome(stopped) == (nil, nil))
    }

    @Test("a stop that arrives while the routes are read wins: a clean stop, no lost-route cause")
    func stopDuringRead() async throws {
        let rig = try MultiLeaseRig(routeCheckInterval: interval)
        let a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        let row = RouteTableDouble.row(for: try rig.link("198.51.100.0/25", a)), routes = rig.routes
        // Only its supervisor is used, which is safe from any thread.
        nonisolated(unsafe) let fixture = rig.fixture
        let once = Counter()
        // The first read from here on finds the route gone, with a stop requested before it answers.
        routes.onRoutes = {
            guard once.next() == 1 else { return }
            _ = fixture.stop(a.lease, a.profile, a.attempt)
            routes.drop(row)
        }
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.exitReason == nil && rig.status(a)?.network?.failure == nil)
    }

    @Test("a proven loss in one family is not hidden by an unreadable other one; only the exact attempt's split routes count")
    func standing() throws {
        let v4 = RouteRequest(prefix: prefix("198.51.100.0/25"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
        let v6 = RouteRequest(prefix: prefix("2001:db8:1::/48"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
        struct OneFamily: RouteTable {
            let rows: [KernelRoute]
            func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
                guard family == .ipv4 else { throw RouteTableError.timedOut }
                return rows
            }
            func get(_: IPPrefix, scope: UInt32?) throws -> KernelRoute? { nil }
            func add(_: RouteRequest) throws {}
            func change(_: RouteRequest) throws {}
            func delete(_: RouteRequest) throws {}
        }
        let full = RouteTableDouble(rows: [RouteTableDouble.row(for: v4), RouteTableDouble.row(for: v6)])
        #expect(RouteStanding.check([v4, v6], table: full) == .standing && RouteStanding.check([], table: full) == .standing)
        for _ in 0..<8 { #expect(RouteStanding.check([v4, v6], table: OneFamily(rows: [])) == .lost) }
        #expect(RouteStanding.check([v4, v6], table: OneFamily(rows: full.rows)) == .unreadable)

        let rig = try MultiLeaseRig(), a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        var table = NetworkOwnership.Table()
        table.register(leaseID: a.lease.leaseID, attemptID: a.attempt, tunnelIndex: 9, metadata: try rig.metadata(a, v4: ["198.51.100.0/25"]))
        let host = RouteRequest(prefix: prefix("198.51.100.53/32"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
        table.view.tunnelRoutes = [.init(owner: a.lease.leaseID, route: v4), .init(owner: a.lease.leaseID, route: host, dnsServer: true),
                                   .init(owner: b.lease.leaseID, route: v6)]
        #expect(table.splitRoutes(leaseID: a.lease.leaseID, attemptID: a.attempt) == [v4])
        #expect(table.splitRoutes(leaseID: a.lease.leaseID, attemptID: b.attempt) == nil)
        #expect(table.splitRoutes(leaseID: b.lease.leaseID, attemptID: b.attempt) == nil)
    }
}

@Suite("Route slice: routes the user leaves out, through the supervisor", .timeLimit(.minutes(1)))
struct LeftOutRouteEngineTests {
    private func row(_ text: String, index: UInt32) -> KernelRoute {
        KernelRoute(prefix: prefix(text), gateway: .link(index: index), interfaceIndex: index, flags: UInt32(RTF_UP | RTF_STATIC))
    }

    @Test("the rest of the pushed route is installed, the report names what was left out, and a stop removes every row")
    func connect() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA)
        let status = try #require(try await rig.connect(a, v4: ["198.51.100.0/24"], leftOut: ["198.51.100.0/25"]))
        #expect(status.engineState == .up && status.network?.installedRouteCount == 1)
        #expect(status.network?.leftOutRoutes == [prefix("198.51.100.0/25")])
        #expect(rig.adds.dropFirst() == [try rig.link("198.51.100.128/25", a)])
        await rig.disconnect(a)
        #expect(rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
    }

    @Test("a VPN with every route left out is up without one")
    func everything() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA)
        let status = try #require(try await rig.connect(a, v4: ["198.51.100.0/24"], leftOut: ["198.51.100.0/24"]))
        #expect(status.engineState == .up && status.network?.installedRouteCount == 0 && status.network?.failure == nil)
        #expect(rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
    }

    @Test("when the other VPN leaves, only the part the user kept is taken over")
    func takeover() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/26", "198.51.100.64/26"])
        try await rig.connect(b, v4: ["198.51.100.0/25"], leftOut: ["198.51.100.0/26"])
        await rig.disconnect(a)
        let taken = RouteTableDouble.row(for: try rig.link("198.51.100.64/26", b))
        #expect(await eventually { rig.routes.rows.contains(taken) })
        #expect(rig.status(b)?.engineState == .up && rig.status(b)?.network?.leftOutRoutes == [prefix("198.51.100.0/26")])
        #expect(rig.routes.rows.filter { $0.interfaceIndex == taken.interfaceIndex } == [taken])
    }

    @Test("a takeover that cannot be proven ends that attempt at once: a left-out range on the tunnel, or no answer; also while it reconnects",
          arguments: [false, true], [false, true])
    func unprovenTakeover(unreadable: Bool, reconnecting: Bool) async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.64/26"])
        try await rig.connect(b, v4: ["198.51.100.0/25"], leftOut: ["198.51.100.0/26"])
        let taken = try rig.link("198.51.100.64/26", b), routes = rig.routes
        let inside = row("198.51.100.16/28", index: try rig.tunnel(b))
        let added = Counter(), reads = Counter()
        routes.onAdd = { request in
            guard request == taken, added.next() == 1 else { return }
            guard unreadable else { return routes.place(inside) }
            // The read back of the added route still answers; the proof after it does not.
            routes.onRoutes = { if reads.next() == 1 { routes.failures[.routes] = .timedOut } }
        }
        if reconnecting {
            try #require(rig.runners[b.lease.leaseID]).push(.reconnecting)
            #expect(await eventually { rig.status(b)?.engineState == .reconnecting })
        }
        await rig.disconnect(a)
        #expect(await eventually { rig.status(b)?.exitReason == .networkApplyFailed })
        #expect(rig.status(b)?.network?.failure == (unreadable ? .unreadable : .leftOutRouted))
        routes.onRoutes = nil
        routes.failures[.routes] = nil
    }

    @Test("a row on the tunnel inside a left-out range ends the attempt before it is up")
    func beforeUp() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA)
        let runner = try await rig.start(a, v4: [], leftOut: ["198.51.100.0/25"])
        _ = runner
        #expect(await eventually { rig.status(a)?.engineState == .up })
        await rig.disconnect(a)

        let b = try rig.member(2, profileB)
        for unit in LeaseJournalSnapshot.interfaceUnits.prefix(8) { rig.routes.place(row("198.51.100.16/28", index: 1_000 + UInt32(unit))) }
        try await rig.connect(b, v4: ["198.51.100.0/24"], leftOut: ["198.51.100.0/25"])
        #expect(await eventually { rig.status(b)?.engineState == .exited })
        #expect(rig.status(b)?.exitReason == .networkApplyFailed && rig.status(b)?.network?.failure == .leftOutRouted)
    }

    @Test("a row that appears there later ends that attempt only")
    func whileConnected() async throws {
        let rig = try MultiLeaseRig(routeCheckInterval: .milliseconds(40))
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"], leftOut: ["198.51.100.0/25"])
        try await rig.connect(b, v4: ["203.0.113.128/25"])
        rig.routes.place(row("198.51.100.16/28", index: try rig.tunnel(a)))
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.exitReason == .networkApplyFailed && rig.status(a)?.network?.failure == .leftOutRouted)
        #expect(rig.status(b)?.engineState == .up && rig.status(b)?.network?.failure == nil)
    }

    @Test("a reconnect adds nothing back, and does not come up with a left-out range on the tunnel")
    func reconnect() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["198.51.100.0/24"], leftOut: ["198.51.100.0/25"])
        let runner = try #require(rig.runners[a.lease.leaseID]), pushed = try rig.metadata(a, v4: ["198.51.100.0/24"]), adds = rig.adds
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(a)?.engineState == .reconnecting })
        runner.push(.metadata(pushed))
        #expect(await eventually { rig.status(a)?.engineState == .up })
        #expect(rig.adds == adds && rig.status(a)?.network?.leftOutRoutes == [prefix("198.51.100.0/25")])

        runner.push(.reconnecting)
        #expect(await eventually { rig.status(a)?.engineState == .reconnecting })
        rig.routes.place(row("198.51.100.0/25", index: try rig.tunnel(a)))
        runner.push(.metadata(pushed))
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .leftOutRouted)
    }
}
#endif
