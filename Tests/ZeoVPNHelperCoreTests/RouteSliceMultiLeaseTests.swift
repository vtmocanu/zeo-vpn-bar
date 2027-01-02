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
                                    configure: {
                                        if let routeCheckInterval { $0.routeCheckInterval = routeCheckInterval }
                                    })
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
    func start(_ member: Member, v4: [String], v6: [String] = [], v6Excludes: [String] = [], leftOut: [String] = [],
               added: [String] = []) async throws -> FakeRunner {
        let index = fixture.harness.processes.launches.count
        guard case .success = fixture.supervisor.start(
            try startRequest(member.lease, profile: member.profile, attempt: member.attempt, gateway: member.gateway, leftOut: leftOut, added: added),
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
                 leftOut: [String] = [], added: [String] = []) async throws -> EngineStatusResult? {
        try await start(member, v4: v4, v6: v6, v6Excludes: v6Excludes, leftOut: leftOut, added: added)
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

    @Test("a range of a local network is in the report, however many other ranges are skipped before it")
    func localNetworkIsNeverHidden() throws {
        let many = (0..<EngineNetworkReport.maximumSkipped + 8).map { RouteSlicePlan.Skipped(prefix: prefix("203.0.113.\($0)/32"), reason: .excluded) }
        func wire(_ local: [RouteSlicePlan.Skipped], ranges: [IPPrefix: LocalRange] = [:]) throws -> EngineNetworkReport {
            let plan = RouteSlicePlan.Plan(outcome: .planned, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: many + local,
                                           dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, crossLease: nil)
            return try #require(EngineSupervisor.networkReport(.init(plan: plan, installed: [], foreignRoutes: [], installedProtectionCount: 0),
                                                               failure: nil, metadata: try metadata(), retained: 0, localRanges: ranges))
        }
        let last = prefix("198.51.100.0/24")
        let atConnect = try wire([.init(prefix: last, reason: .localNetwork)])
        #expect(atConnect.skipped.first == .init(prefix: last, reason: .localNetwork) && atConnect.skippedOverflow == 9)
        // Not hidden either by ranges that the VPN keeps.
        var ranges = Dictionary(uniqueKeysWithValues: (0..<40).map { (prefix("192.0.2.\($0)/32"), LocalRange.kept) })
        ranges[last] = .notRestored
        #expect(try wire([], ranges: ranges).skipped.first == .init(prefix: last, reason: .localNetworkGone))
    }
}

@Suite("Route slice M5: a local network that appears while VPNs are up", .timeLimit(.minutes(1)))
struct LocalNetworkArrivalTests {
    private let lan = "198.51.100.0/24"

    /// The local network's own connected route, on another interface.
    private func connected(_ text: String) -> KernelRoute {
        KernelRoute(prefix: prefix(text), gateway: .link(index: 5), interfaceIndex: 5, flags: UInt32(RTF_UP))
    }

    private func rig() throws -> MultiLeaseRig {
        let rig = try MultiLeaseRig(routeCheckInterval: .milliseconds(40))
        rig.routes.longestPrefixWith = { [] }
        return rig
    }

    private func set(_ rig: MultiLeaseRig, lans: [String]?) {
        let snapshot = rig.fixture.harness.snapshot
        snapshot.lock.withLock { snapshot.lans = lans?.map(prefix) }
    }

    private func reasons(_ rig: MultiLeaseRig, _ member: Member) -> [String: EngineNetworkReport.SkipReason] {
        Dictionary((rig.status(member)?.network?.skipped ?? []).map { ($0.prefix.rawValue, $0.reason) }, uniquingKeysWith: { first, _ in first })
    }

    /// Waits until `count` more dumps ran, so checks certainly happened.
    private func checks(_ rig: MultiLeaseRig, _ count: Int = 8) async -> Bool {
        let before = rig.routes.operations.filter { $0 == .routes }.count
        return await eventually { rig.routes.operations.filter { $0 == .routes }.count >= before + count }
    }

    @Test("only the colliding route goes: its VPN and the other one stay up, and the report says why")
    func onlyThatRoute() async throws {
        let rig = try rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/25", "203.0.113.128/25"])
        try await rig.connect(b, v4: ["198.18.0.0/16"])
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetwork })
        #expect(await checks(rig))
        #expect(rig.deletes == [try rig.link("198.51.100.0/25", a)])
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.failure == nil && rig.status(a)?.network?.installedRouteCount == 1)
        #expect(rig.status(b)?.engineState == .up && rig.status(b)?.network?.skipped == [])
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link("203.0.113.128/25", a))))
        await rig.disconnect(a)
        await rig.disconnect(b)
        #expect(rig.health == .active && rig.routes.rows == [RouteTableDouble.row(for: defaultRoute), connected(lan)])
    }

    @Test("a route the user added yields to a local network and comes back after it like any other")
    func addedRoute() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["203.0.113.128/25"], added: ["198.51.100.0/25"])
        let route = RouteTableDouble.row(for: try rig.link("198.51.100.0/25", a))
        #expect(rig.routes.rows.contains(route))
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetwork })
        #expect(!rig.routes.rows.contains(route))
        rig.routes.drop(connected(lan))
        set(rig, lans: [])
        #expect(await eventually { rig.routes.rows.contains(route) })
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.failure == nil)
        await rig.disconnect(a)
    }

    @Test("a VPN's wider route stays: the smaller local network wins by itself")
    func widerRouteStays() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["198.51.0.0/16"])
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await checks(rig))
        #expect(rig.deletes.isEmpty && rig.status(a)?.engineState == .up && reasons(rig, a).isEmpty)
    }

    @Test("while the system has not put its own route back, the report says that the local network may not be reachable")
    func notBackYet() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan])
        set(rig, lans: [lan])
        // The first look only reads and reports the same: wait for the delete,
        // because the system's route cannot stand beside the VPN's.
        try #require(await eventually { reasons(rig, a)[lan] == .localNetworkUnreachable && rig.status(a)?.network?.installedRouteCount == 0 })
        #expect(rig.status(a)?.engineState == .up)
        rig.routes.place(connected(lan))
        #expect(await eventually { reasons(rig, a)[lan] == .localNetwork })
        #expect(rig.deletes.count == 1)
    }

    @Test("the system's own route already took the key: it is left alone and the VPN stays up")
    func alreadyReplaced() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan])
        // The table changes between two checks, inside the section, as one step.
        let row = RouteTableDouble.row(for: try rig.link(lan, a))
        _ = rig.network.withSection { _ in
            rig.routes.replace(row, with: connected(lan))
            set(rig, lans: [lan])
        }
        #expect(await eventually { reasons(rig, a)[lan] == .localNetwork })
        #expect(await checks(rig))
        #expect(rig.deletes.isEmpty && rig.routes.rows.contains(connected(lan)) && rig.status(a)?.engineState == .up)
    }

    @Test("a local network that takes the key between the two reads of a check is no loss; a route that is just gone is one", arguments: [true, false])
    func arrivesBetweenTheReads(networkComes: Bool) async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        let row = RouteTableDouble.row(for: try rig.link(lan, a)), routes = rig.routes, snapshot = rig.fixture.harness.snapshot
        let route = connected(lan), network = prefix(lan)
        snapshot.lock.withLock {
            snapshot.afterAttachedRead = {
                routes.replace(row, with: route)
                if networkComes { snapshot.lock.withLock { snapshot.lans = [network] } }
            }
        }
        if networkComes {
            #expect(await eventually { reasons(rig, a)[lan] == .localNetwork })
            #expect(await checks(rig))
            #expect(rig.status(a)?.engineState == .up && rig.deletes.isEmpty && rig.status(a)?.network?.failure == nil)
        } else {
            #expect(await eventually { rig.status(a)?.engineState == .exited })
            #expect(rig.status(a)?.network?.failure == .routesLost)
        }
    }

    @Test("the second look after a loss deletes nothing, also when the first one saw the same collision")
    func secondLookOnlyReads() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        let other = RouteTableDouble.row(for: try rig.link("203.0.113.128/25", a)), routes = rig.routes, snapshot = rig.fixture.harness.snapshot
        let first = [prefix(lan)], second = [prefix("198.18.7.0/24"), prefix(lan)]
        snapshot.lock.withLock {
            snapshot.lans = first
            snapshot.afterAttachedRead = {
                routes.drop(other)
                snapshot.lock.withLock { snapshot.lans = second }
            }
        }
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .routesLost && rig.deletes.isEmpty)
    }

    @Test("a takeover that a late local network narrows writes no protection for the range it leaves out")
    func narrowedTakeoverProtection() async throws {
        let rig = try MultiLeaseRig(resolvers: ["198.51.100.53"], routeCheckInterval: .milliseconds(40))
        rig.routes.longestPrefixWith = { [] }
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB), host = prefix("198.51.100.53/32")
        try await rig.connect(b, v4: ["198.51.100.0/25", "198.18.0.0/16"])
        #expect(rig.adds.contains { $0.prefix == host })
        try await rig.connect(a, v4: ["198.51.100.0/25", "198.18.0.0/16"])
        let snapshot = rig.fixture.harness.snapshot, late = LocalNetwork(prefix: prefix(lan), interfaceIndex: 5)
        let before = rig.adds.filter { $0.prefix == host }.count
        rig.routes.place(connected(lan))
        snapshot.lock.withLock { snapshot.attached = [late] }
        await rig.disconnect(b)
        #expect(await eventually { rig.adds.contains((try? rig.link("198.18.0.0/16", a)) ?? defaultRoute) })
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/25", a)) && rig.status(a)?.engineState == .up)
        #expect(rig.adds.filter { $0.prefix == host }.count == before)
        #expect(try rig.journaled(a).allSatisfy { $0.request?.prefix != host })
        #expect(!rig.routes.rows.contains { $0.prefix == host })
    }

    @Test("another VPN does not take the range over while the local network has it")
    func noTakeover() async throws {
        let rig = try rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: [lan])
        try await rig.connect(b, v4: [lan, "203.0.113.128/25"])
        #expect(reasons(rig, b)[lan] == .ownedByOtherProfile)
        rig.routes.place(connected("198.51.0.0/16"))
        set(rig, lans: ["198.51.0.0/16"])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetwork })
        await rig.disconnect(a)
        #expect(await checks(rig))
        #expect(try rig.status(b)?.engineState == .up && !rig.adds.contains(rig.link(lan, b)))
    }

    @Test("a range taken out comes back by itself once the local network is gone, and nothing is reported any more")
    func comesBack() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["198.51.100.0/25", "203.0.113.128/25"])
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetwork })
        rig.routes.drop(connected(lan))
        set(rig, lans: [])
        let back = try rig.link("198.51.100.0/25", a)
        #expect(await eventually { reasons(rig, a).isEmpty && rig.status(a)?.network?.installedRouteCount == 2 })
        #expect(await checks(rig))
        #expect(rig.adds.filter { $0 == back }.count == 2 && rig.routes.rows.contains(RouteTableDouble.row(for: back)))
        #expect(rig.status(a)?.engineState == .up && rig.deletes.count == 1)
        await rig.disconnect(a)
        #expect(rig.health == .active && rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)])
    }

    @Test("a range left out at the connect comes in once that local network is gone, also when another VPN's release planned in between", arguments: [false, true])
    func comesInAfterConnect(takeover: Bool) async throws {
        let rig = try rig(), a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        if takeover { try await rig.connect(b, v4: ["198.18.0.0/16"]) }
        try await rig.connect(a, v4: ["198.51.100.0/25", "203.0.113.128/25", "198.18.0.0/16"])
        #expect(await checks(rig))
        #expect(reasons(rig, a)["198.51.100.0/25"] == .localNetwork && rig.deletes.isEmpty)
        if takeover {
            await rig.disconnect(b)
            #expect(await eventually { rig.status(a)?.network?.installedRouteCount == 2 })
            #expect(reasons(rig, a)["198.51.100.0/25"] == .localNetwork)
        }
        rig.routes.drop(connected(lan))
        set(rig, lans: [])
        #expect(await eventually { reasons(rig, a).isEmpty && rig.status(a)?.network?.installedRouteCount == 3 })
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link("198.51.100.0/25", a))) && rig.status(a)?.engineState == .up)
    }

    @Test("while the system's own row outlives its network, the range is reported as not back, and it is tried again")
    func waitsForTheRow() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan])
        let table = rig.routes, system = connected(lan)
        table.onDelete = { _ in table.onDelete = nil; table.place(system) }
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetwork })
        set(rig, lans: [])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetworkGone })
        #expect(await checks(rig))
        #expect(reasons(rig, a)[lan] == .localNetworkGone && table.rows.contains(system) && rig.status(a)?.engineState == .up)
        table.drop(system)
        #expect(await eventually { reasons(rig, a).isEmpty && rig.status(a)?.network?.installedRouteCount == 1 })
    }

    @Test("a look that cannot be read starts the count again, for a delete and for a restore")
    func unreadLookBetween() throws {
        let rig = try MultiLeaseRig(), a = try rig.member(1, profileA)
        let route = RouteRequest(prefix: prefix(lan), gateway: .link(index: 9), interfaceIndex: 9, scoped: false), own = RouteTableDouble.row(for: route)
        var table = NetworkOwnership.Table()
        table.register(leaseID: a.lease.leaseID, attemptID: a.attempt, tunnelIndex: 9, metadata: try rig.metadata(a, v4: [lan]))
        table.view.tunnelRoutes = [.init(owner: a.lease.leaseID, route: route)]
        let kernel = RouteTableDouble(rows: [own]), there = [LocalNetwork(prefix: prefix(lan), interfaceIndex: 5)]
        func look(_ networks: [LocalNetwork]?) -> LocalNetworkSettlement? {
            table.settleLocalNetworks(leaseID: a.lease.leaseID, attemptID: a.attempt, localNetworks: networks, yields: { _ in true }, table: kernel)
        }
        #expect(look(there)?.withdrawn == [] && look(nil) == nil && look(there)?.withdrawn == [] && kernel.rows == [own])
        #expect(look(there)?.withdrawn == [route] && kernel.rows.isEmpty)
        #expect(look([])?.restorable == [] && look(nil) == nil && look([])?.restorable == [])
        #expect(look([])?.restorable == [prefix(lan)])
    }

    @Test("a smaller local network inside the range keeps the route out until it has a route of its own")
    func smallerNetworkInside() async throws {
        let rig = try rig(), a = try rig.member(1, profileA), smaller = "198.51.100.128/25"
        try await rig.connect(a, v4: [lan])
        // One row for a range: the system's own comes after the delete.
        let table = rig.routes, system = connected(lan)
        table.onDelete = { _ in table.onDelete = nil; table.place(system) }
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetwork && !rig.deletes.isEmpty })
        // The Mac moves; the new network's route is not there yet.
        _ = rig.network.withSection { _ in
            rig.routes.drop(connected(lan))
            set(rig, lans: [smaller])
        }
        #expect(await checks(rig, 16))
        let route = try rig.link(lan, a)
        #expect(rig.adds.filter { $0 == route }.count == 1 && rig.status(a)?.engineState == .up)
        rig.routes.place(connected(smaller))
        #expect(await eventually { rig.routes.rows.contains(RouteTableDouble.row(for: route)) && reasons(rig, a).isEmpty })
    }

    @Test("a write that fails in a restore ends the attempt, and the report counts what was verified before it")
    func partialRestore() async throws {
        let rig = try rig(), a = try rig.member(1, profileA), halves = ["198.51.100.0/25", "198.51.100.128/25"]
        try await rig.connect(a, v4: halves + ["203.0.113.128/25"])
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await eventually { rig.status(a)?.network?.installedRouteCount == 1 })
        rig.routes.fail(.add(try rig.link(halves[1], a)), with: .timedOut)
        rig.routes.drop(connected(lan))
        set(rig, lans: [])
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .routesUnverified && rig.status(a)?.network?.installedRouteCount == 2)
    }

    @Test("a range that another VPN took meanwhile is not restored; the report names that VPN")
    func otherVPNHasIt() async throws {
        let rig = try rig(), a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        rig.routes.place(connected("198.51.0.0/16"))
        set(rig, lans: ["198.51.0.0/16"])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetwork })
        // One look apart from the restore: the other VPN connects first.
        rig.routes.drop(connected("198.51.0.0/16"))
        rig.fixture.harness.snapshot.lock.withLock { rig.fixture.harness.snapshot.lans = nil }
        #expect(await checks(rig))
        set(rig, lans: [])
        try await rig.connect(b, v4: [lan])
        #expect(await checks(rig))
        let own = RouteTableDouble.row(for: try rig.link(lan, a)), other = RouteTableDouble.row(for: try rig.link(lan, b))
        #expect(rig.routes.rows.contains(own) != rig.routes.rows.contains(other), "exactly one VPN has the range")
        #expect(rig.status(a)?.engineState == .up && rig.status(b)?.engineState == .up)
    }

    @Test("a local network of another kind takes nothing: the VPN keeps its route and the collision is reported")
    func notOrdinary() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        rig.routes.place(connected("198.0.0.0/8"))
        set(rig, lans: ["198.0.0.0/8"])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetworkKept })
        #expect(await checks(rig))
        #expect(rig.deletes.isEmpty && rig.status(a)?.engineState == .up && rig.status(a)?.network?.installedRouteCount == 2)
        set(rig, lans: [])
        #expect(await eventually { reasons(rig, a).isEmpty })
    }

    @Test("the same at the connect: the VPN gets its route inside a local network of another kind, and the collision is reported")
    func notOrdinaryAtConnect() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        rig.routes.place(connected("198.0.0.0/8"))
        set(rig, lans: ["198.0.0.0/8"])
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.installedRouteCount == 2)
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link(lan, a))))
        #expect(await eventually { reasons(rig, a) == [lan: .localNetworkKept] })
        #expect(await checks(rig))
        #expect(rig.deletes.isEmpty && rig.status(a)?.engineState == .up)
    }

    @Test("a local network of another kind with exactly the VPN's range keeps it: the system has one route for it, and the report says so")
    func notOrdinarySameRange() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        rig.fixture.harness.snapshot.lock.withLock { rig.fixture.harness.snapshot.yielding = { _ in false } }
        let theirs = connected(lan)
        rig.routes.place(theirs)
        set(rig, lans: [lan])
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        #expect(await checks(rig))
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.installedRouteCount == 1)
        #expect(reasons(rig, a) == [lan: .foreignRoute])
        #expect(rig.routes.rows.contains(theirs) && rig.deletes.isEmpty)
    }

    @Test("a range left to an ordinary local network goes back to the VPN when only a local network of another kind holds it")
    func ordinaryReplacedByAnother() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        try await rig.connect(a, v4: ["198.51.100.0/25", "203.0.113.128/25"])
        #expect(await eventually { reasons(rig, a) == ["198.51.100.0/25": .localNetwork] })
        rig.routes.drop(connected(lan))
        rig.routes.place(connected("198.0.0.0/8"))
        set(rig, lans: ["198.0.0.0/8"])
        #expect(await eventually { rig.status(a)?.network?.installedRouteCount == 2 })
        #expect(await eventually { reasons(rig, a) == ["198.51.100.0/25": .localNetworkKept] })
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: try rig.link("198.51.100.0/25", a))))
        #expect(rig.status(a)?.engineState == .up && rig.deletes.isEmpty)
    }

    @Test("only private networks of an ordinary size may take a range")
    func ordinary() throws {
        // From bytes: private addresses are not written into the repository.
        func judge(_ bytes: [UInt8], _ length: Int) throws -> Bool {
            let full = bytes + Array(repeating: 0, count: (bytes[0] >= 0xfc || bytes[0] == 0x20 ? 16 : 4) - bytes.count)
            return LocalNetworkCollision.isOrdinary(try RoutePrefixArithmetic.prefix(bytes: full, length: length, family: full.count == 4 ? .ipv4 : .ipv6))
        }
        for (bytes, length) in [([10], 16), ([10, 1, 2], 24), ([172, 16], 16), ([172, 31, 4], 22), ([192, 168], 16), ([192, 168, 1], 24), ([0xfd, 1], 64)] as [([UInt8], Int)] {
            #expect(try judge(bytes, length), "\(bytes)/\(length)")
        }
        for (bytes, length) in [([10], 8), ([10], 15), ([172, 15], 16), ([172, 32], 16), ([192, 169], 16), ([192, 0, 2], 24), ([0], 1), ([128], 1),
                                ([100, 64], 16), ([0xfd, 1], 48), ([0x20, 1], 64)] as [([UInt8], Int)] {
            #expect(try !judge(bytes, length), "\(bytes)/\(length)")
        }
        // The system's reader has the same rule for plans, checks and DNS.
        let ordinary = try RoutePrefixArithmetic.prefix(bytes: [10, 1, 2, 0], length: 24, family: .ipv4)
        let wide = try RoutePrefixArithmetic.prefix(bytes: [10, 0, 0, 0], length: 8, family: .ipv4)
        let reader = SystemNetworkSnapshotReader()
        #expect(reader.yields(ordinary) && !reader.yields(wide) && !reader.yields(prefix(lan)))
        let snapshot = FakeNetworkSnapshot()
        snapshot.yielding = reader.yields
        snapshot.lans = [wide, ordinary, prefix(lan)]
        #expect(snapshot.localNetworks() == [ordinary] && snapshot.attachedSubnets()?.count == 3)
        snapshot.lans = nil
        #expect(snapshot.localNetworks() == nil)
    }

    @Test("a wider route of the same VPN stays its own, and a takeover beside a route taken out still works")
    func takeoverBesideWiderRoute() async throws {
        let rig = try rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(b, v4: ["198.18.0.0/16"])
        try await rig.connect(a, v4: ["198.51.0.0/16", "198.51.100.0/25", "198.18.0.0/16"])
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetwork })
        rig.routes.drop(connected(lan))
        set(rig, lans: [])
        await rig.disconnect(b)
        let taken = try rig.link("198.18.0.0/16", a), wider = try rig.link("198.51.0.0/16", a)
        #expect(await eventually { rig.routes.rows.contains(RouteTableDouble.row(for: taken)) })
        #expect(rig.routes.rows.contains(RouteTableDouble.row(for: wider)) && rig.status(a)?.network?.failure == nil)
        let narrow = try rig.link("198.51.100.0/25", a)
        #expect(await eventually { rig.routes.rows.contains(RouteTableDouble.row(for: narrow)) })
    }

    @Test("a delete that cannot be read back is not taken for a lost route: the next check settles it, also when the local network is gone", arguments: [false, true])
    func openDelete(gone: Bool) async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        let table = rig.routes, snapshot = rig.fixture.harness.snapshot
        table.onDelete = { _ in
            table.failNextDumps(1)
            if gone { snapshot.lock.withLock { snapshot.lans = [] } }
        }
        set(rig, lans: [lan])
        // With the network gone, the route comes back as well.
        let route = try rig.link(lan, a)
        #expect(await eventually { gone ? rig.adds.filter { $0 == route }.count == 2 : rig.network.snapshot.leases.first?.withheld == [prefix(lan)] })
        #expect(await checks(rig))
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.failure == nil && rig.deletes.count == 1)
    }

    @Test("another route lost in the same check as an unread delete is still a proven loss")
    func openDeleteHidesNoLoss() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan, "203.0.113.128/25"])
        let table = rig.routes, other = RouteTableDouble.row(for: try rig.link("203.0.113.128/25", a))
        table.onDelete = { _ in
            table.failNextDumps(1)
            table.drop(other)
        }
        set(rig, lans: [lan])
        #expect(await eventually { rig.status(a)?.exitReason == .networkApplyFailed })
        #expect(rig.status(a)?.network?.failure == .routesLost && rig.deletes.count == 1)
    }

    @Test("a row that is not exactly ours is never deleted, whatever differs")
    func onlyTheExactRow() throws {
        let route = RouteRequest(prefix: prefix(lan), gateway: .link(index: 9), interfaceIndex: 9, scoped: false), own = RouteTableDouble.row(for: route)
        let others: [(KernelRoute, LocalNetworkCollision.Withdrawal)] = [
            (KernelRoute(prefix: own.prefix, gateway: .address(address("192.0.2.1"), scope: 0), interfaceIndex: 9, flags: own.flags | UInt32(RTF_GATEWAY)), .foreign),
            (KernelRoute(prefix: own.prefix, gateway: own.gateway, interfaceIndex: 9, flags: own.flags | UInt32(RTF_REJECT)), .foreign),
            (KernelRoute(prefix: own.prefix, gateway: own.gateway, interfaceIndex: 9, flags: own.flags | UInt32(RTF_IFSCOPE)), .foreign),
            (connected(lan), .gone),
        ]
        for (row, expected) in others {
            let table = RouteTableDouble(rows: [row])
            #expect(LocalNetworkCollision.withdraw(route, table: table) == expected)
            #expect(table.rows == [row] && !table.operations.contains(.delete(route)))
        }
        let table = RouteTableDouble(rows: [own])
        #expect(LocalNetworkCollision.withdraw(route, table: table) == .gone && table.rows.isEmpty)
    }

    @Test("the first look at a collision only reads: a system route that comes before the second one is never deleted")
    func secondLook() throws {
        let rig = try MultiLeaseRig(), a = try rig.member(1, profileA)
        let route = RouteRequest(prefix: prefix(lan), gateway: .link(index: 9), interfaceIndex: 9, scoped: false), own = RouteTableDouble.row(for: route)
        let networks = [LocalNetwork(prefix: prefix(lan), interfaceIndex: 5)]
        for replaced in [true, false] {
            var table = NetworkOwnership.Table()
            table.register(leaseID: a.lease.leaseID, attemptID: a.attempt, tunnelIndex: 9, metadata: try rig.metadata(a, v4: [lan]))
            table.view.tunnelRoutes = [.init(owner: a.lease.leaseID, route: route)]
            let kernel = RouteTableDouble(rows: [own])
            func look(_ networks: [LocalNetwork]) -> LocalNetworkSettlement? {
                table.settleLocalNetworks(leaseID: a.lease.leaseID, attemptID: a.attempt, localNetworks: networks, yields: { _ in true }, table: kernel)
            }
            #expect(look(networks)?.ranges == [prefix(lan): .unreachable] && kernel.rows == [own])
            // A network that was gone in between is new again.
            #expect(look([])?.ranges == [:] && look(networks)?.withdrawn == [] && kernel.rows == [own])
            // So is the same range on another interface, or another network.
            #expect(look([.init(prefix: prefix(lan), interfaceIndex: 6)])?.withdrawn == [] && kernel.rows == [own])
            #expect(look([.init(prefix: prefix("198.51.0.0/16"), interfaceIndex: 6)])?.withdrawn == [] && look(networks)?.withdrawn == [])
            #expect(kernel.rows == [own])
            if replaced { kernel.replace(own, with: connected(lan)) }
            #expect(look(networks)?.withdrawn == [route])
            #expect(kernel.operations.contains(.delete(route)) == !replaced && kernel.rows == (replaced ? [connected(lan)] : []))
        }
    }

    @Test("a local network that comes between a takeover's plan and its writes keeps its range")
    func arrivesDuringTakeover() async throws {
        let rig = try rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(b, v4: ["198.51.100.0/25", "198.18.0.0/16"])
        try await rig.connect(a, v4: ["198.51.100.0/25", "198.18.0.0/16"])
        // The plan reads no local network; every later read has the interface.
        let snapshot = rig.fixture.harness.snapshot, late = LocalNetwork(prefix: prefix(lan), interfaceIndex: 5)
        rig.routes.place(connected(lan))
        snapshot.lock.withLock { snapshot.attached = [late] }
        await rig.disconnect(b)
        #expect(await eventually { rig.adds.contains((try? rig.link("198.18.0.0/16", a)) ?? defaultRoute) })
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetwork })
        #expect(!rig.adds.contains(try rig.link("198.51.100.0/25", a)) && rig.status(a)?.engineState == .up)
    }

    @Test("a wider route left by another VPN stays out while the local network lacks its own route, and comes once it has it", arguments: [false, true])
    func widerTakeover(hasRoute: Bool) async throws {
        let rig = try rig(), wide = "198.51.0.0/16"
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(b, v4: [wide])
        try await rig.connect(a, v4: [lan, wide])
        #expect(reasons(rig, a)[wide] == .ownedByOtherProfile)
        // The system has one row for a range: its own comes after the delete.
        if hasRoute {
            let table = rig.routes, route = connected(lan)
            table.onDelete = { _ in table.onDelete = nil; table.place(route) }
        }
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)[lan] == (hasRoute ? .localNetwork : .localNetworkUnreachable) && !rig.deletes.isEmpty })
        await rig.disconnect(b)
        #expect(await checks(rig))
        #expect(rig.adds.contains(try rig.link(wide, a)) == hasRoute && rig.status(a)?.engineState == .up)
        #expect(reasons(rig, a)[wide] == (hasRoute ? nil : .localNetwork))
        guard !hasRoute else { return }
        rig.routes.place(connected(lan))
        #expect(await eventually { reasons(rig, a)[wide] == nil && rig.routes.rows.contains(RouteTableDouble.row(for: (try? rig.link(wide, a)) ?? defaultRoute)) && rig.status(a)?.network?.installedRouteCount == 1 })
        #expect(rig.status(a)?.engineState == .up)
    }

    @Test("a table that stays unreadable after the delete ends the attempt as routesUnverified, never as lost")
    func openDeleteStaysUnreadable() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan])
        let table = rig.routes
        table.onDelete = { _ in table.fail(.routes, with: .timedOut) }
        set(rig, lans: [lan])
        #expect(await eventually { rig.status(a)?.exitReason == .networkApplyFailed })
        #expect(rig.status(a)?.network?.failure == .routesUnverified)
    }

    @Test("the system takes the key between the read and the delete: the missing route is reported, never called reachable")
    func replacedBeforeDelete() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [lan])
        let table = rig.routes, row = RouteTableDouble.row(for: try rig.link(lan, a)), system = connected(lan)
        table.onDelete = { _ in table.replace(row, with: system) }
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)[lan] == .localNetworkUnreachable })
        #expect(await checks(rig))
        #expect(rig.status(a)?.engineState == .up && rig.deletes.count == 1)
    }

    @Test("a range is local only by the network's own on-link route, on its interface, with no protection route inside it")
    func isLocal() {
        func judge(_ rows: [KernelRoute]) -> Bool {
            let table = RouteTableDouble(rows: rows + [RouteTableDouble.row(for: defaultRoute)])
            table.longestPrefixWith = { [] }
            return LocalNetworkCollision.isLocal(prefix("198.51.100.0/25"), localNetworks: [.init(prefix: prefix(lan), interfaceIndex: 5)], table: table)
        }
        func row(_ text: String, _ gateway: KernelRoute.Gateway, on index: UInt32, flags: Int32 = RTF_UP) -> KernelRoute {
            KernelRoute(prefix: prefix(text), gateway: gateway, interfaceIndex: index, flags: UInt32(flags))
        }
        let own = connected(lan), router = KernelRoute.Gateway.address(address("192.0.2.1"), scope: 0)
        #expect(judge([own]))
        #expect(!judge([]), "only the default route")
        #expect(!judge([row(lan, .link(index: 6), on: 6)]), "another interface")
        #expect(!judge([row(lan, router, on: 5)]), "through a router")
        #expect(!judge([row(lan, .link(index: 5), on: 5, flags: RTF_UP | RTF_REJECT)]))
        #expect(!judge([own, row("198.51.100.0/26", .link(index: 9), on: 9)]), "the host still selects another tunnel")
        #expect(!judge([own, row("198.51.100.77/32", router, on: 4, flags: RTF_UP | RTF_HOST | RTF_PROTO1)]), "a protection route inside")
    }

    @Test("local networks that cannot be read change nothing; a delete that fails is tried again and the route stays reported")
    func unreadableAndFailed() async throws {
        let rig = try rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["198.51.100.0/25"])
        set(rig, lans: nil)
        #expect(await checks(rig))
        #expect(rig.deletes.isEmpty && rig.status(a)?.engineState == .up && reasons(rig, a).isEmpty)
        let route = try rig.link("198.51.100.0/25", a)
        rig.routes.fail(.delete(route), with: .timedOut)
        rig.routes.place(connected(lan))
        set(rig, lans: [lan])
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetworkUnreachable && rig.deletes.count >= 2 })
        #expect(rig.status(a)?.engineState == .up && rig.status(a)?.network?.installedRouteCount == 1)
        rig.routes.fail(.delete(route), with: nil)
        #expect(await eventually { reasons(rig, a)["198.51.100.0/25"] == .localNetwork })
        #expect(rig.status(a)?.network?.installedRouteCount == 0)
    }

    @Test("which routes the DNS servers need: for a server, its neighbour, or its own host route")
    func carriesDNS() {
        func owned(_ text: String, dns: Bool = false) -> NetworkOwnershipRoute {
            .init(owner: LeaseID(), route: .init(prefix: prefix(text), gateway: .link(index: 9), interfaceIndex: 9, scoped: false), dnsServer: dns)
        }
        let servers = [address("198.51.100.53")]
        #expect(LocalNetworkCollision.carriesDNS(owned(lan), servers: servers))
        #expect(LocalNetworkCollision.carriesDNS(owned("198.51.100.52/32"), servers: servers))
        #expect(LocalNetworkCollision.carriesDNS(owned("203.0.113.5/32", dns: true), servers: []))
        #expect(!LocalNetworkCollision.carriesDNS(owned("198.51.100.128/25"), servers: servers))
    }
}

@Suite("Route slice M5: the protections follow the Mac to another router", .timeLimit(.minutes(1)))
struct RouterChangeTests {
    private let covering = "198.51.100.0/24"
    private let other = RouteRequest(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.254")), interfaceIndex: 5, scoped: false)
    private var moved: RouteRequest { hostProtection(resolver, via: "192.0.2.254", index: 5) }

    private func rig(_ resolvers: [String] = [resolver]) throws -> MultiLeaseRig {
        let rig = try MultiLeaseRig(resolvers: resolvers, repointsEnabled: true, routeCheckInterval: .milliseconds(40))
        // Lookups answer as the kernel does.
        rig.routes.longestPrefixWith = { [] }
        return rig
    }

    /// The main network is another one, in one step as the kernel shows it.
    private func changeRouter(_ rig: MultiLeaseRig) {
        rig.routes.replace(RouteTableDouble.row(for: defaultRoute), with: RouteTableDouble.row(for: other))
    }

    private func set(_ rig: MultiLeaseRig, resolvers: [String]) {
        let snapshot = rig.fixture.harness.snapshot
        snapshot.lock.withLock { snapshot.resolvers = resolvers.map(address) }
    }

    /// Lookups of `host` select a way outside every tunnel, whatever stands.
    private func outside(_ rig: MultiLeaseRig, _ host: String) {
        rig.routes.selections[.init(prefix: prefix(host + "/32"), scope: nil)] = RouteTableDouble.row(for: other)
    }

    private func has(_ rig: MultiLeaseRig, _ request: RouteRequest) -> Bool { rig.routes.rows.contains(RouteTableDouble.row(for: request)) }

    private func writes(_ rig: MultiLeaseRig, after mark: Int) -> [RouteTableDouble.Operation] {
        rig.routes.operations.dropFirst(mark).filter {
            switch $0 { case .add, .change, .delete: true; case .get, .routes: false }
        }
    }

    /// Waits until `count` more dumps ran, so looks certainly happened.
    private func looks(_ rig: MultiLeaseRig, _ count: Int = 16) async -> Bool {
        let before = rig.routes.operations.filter { $0 == .routes }.count
        return await eventually { rig.routes.operations.filter { $0 == .routes }.count >= before + count }
    }

    /// Everybody leaves; only the default given stands.
    private func end(_ rig: MultiLeaseRig, _ members: [Member], default route: RouteRequest) async {
        for member in members { await rig.disconnect(member) }
        #expect(await eventually { rig.routes.rows == [RouteTableDouble.row(for: route)] })
        #expect(await eventually { members.allSatisfy { (try? rig.fixture.journalEngine($0.lease)) == .some(nil) } })
        #expect(rig.health == .active)
    }

    @Test("two VPNs share a protection: one change in place, never an empty key, and both stay up")
    func newRouter() async throws {
        let rig = try self.rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: [covering])
        try await rig.connect(b, v4: ["198.51.100.0/25"])
        let mark = rig.routes.operations.count
        changeRouter(rig)
        #expect(await eventually { (try? rig.journaled(a)) == [record(moved)] })
        #expect(await looks(rig))
        #expect(writes(rig, after: mark) == [.change(moved)] && has(rig, moved))
        #expect(rig.network.snapshot.view.protections == [.init(holder: a.lease.leaseID, record: record(moved),
                                                                 references: [a.lease.leaseID, b.lease.leaseID])])
        #expect(rig.status(a)?.engineState == .up && rig.status(b)?.engineState == .up)
        await end(rig, [a, b], default: other)
    }

    @Test("both networks up at once: the other one alone changes nothing, only the Mac's choice does")
    func bothNetworks() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        var scoped = RouteTableDouble.row(for: other)
        scoped = KernelRoute(prefix: scoped.prefix, gateway: scoped.gateway, interfaceIndex: 5, flags: scoped.flags | UInt32(RTF_IFSCOPE))
        let mark = rig.routes.operations.count
        rig.routes.place(scoped)
        #expect(await looks(rig))
        #expect(writes(rig, after: mark).isEmpty && has(rig, hostProtection(resolver)))
        rig.routes.drop(scoped)
        changeRouter(rig)
        #expect(await eventually { has(rig, moved) })
        #expect(writes(rig, after: mark) == [.change(moved)] && rig.status(a)?.engineState == .up)
        await end(rig, [a], default: other)
    }

    /// Nothing of the VPN gets out meanwhile either.
    @Test("the old network goes first and takes the route along: nothing is written until there is a way, then it is added once")
    func oldNetworkGone() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        // A virtual machine's network has a way of its own for good, scoped to it.
        rig.routes.place(KernelRoute(prefix: prefix("0.0.0.0/0"), gateway: .link(index: 7), interfaceIndex: 7, flags: UInt32(RTF_UP | RTF_IFSCOPE)))
        let mark = rig.routes.operations.count
        rig.routes.purge(interfaceIndex: 4)
        #expect(await looks(rig))
        #expect(writes(rig, after: mark).isEmpty && rig.status(a)?.engineState == .up)
        #expect(try rig.journaled(a) == [record(hostProtection(resolver))])
        rig.routes.place(RouteTableDouble.row(for: other))
        #expect(await eventually { (try? rig.journaled(a)) == [record(moved)] })
        #expect(await looks(rig))
        #expect(writes(rig, after: mark) == [.add(moved)] && has(rig, moved) && rig.status(a)?.engineState == .up)
        rig.routes.purge(interfaceIndex: 7)
        await end(rig, [a], default: other)
    }

    @Test("a VPN's own server is followed too, also while its transport reconnects")
    func whileReconnecting() async throws {
        let rig = try self.rig([]), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["203.0.113.0/25"])
        let old = hostProtection("203.0.113.1"), new = hostProtection("203.0.113.1", via: "192.0.2.254", index: 5)
        #expect(try rig.journaled(a) == [record(old)])
        try #require(rig.runners[a.lease.leaseID]).push(.reconnecting)
        #expect(await eventually { rig.status(a)?.engineState == .reconnecting })
        changeRouter(rig)
        #expect(await eventually { (try? rig.journaled(a)) == [record(new)] })
        #expect(has(rig, new) && rig.status(a)?.engineState == .reconnecting && rig.deletes.isEmpty)
        await end(rig, [a], default: other)
    }

    @Test("the address is inside the new local network: a standing route is kept; one that went comes back on that network", arguments: [false, true])
    func insideLocalNetwork(gone: Bool) async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let mark = rig.routes.operations.count
        if gone { rig.routes.purge(interfaceIndex: 4) }
        let lan = KernelRoute(prefix: prefix("198.51.100.48/28"), gateway: .link(index: 5), interfaceIndex: 5, flags: UInt32(RTF_UP))
        rig.routes.place(lan)
        let onLink = RouteRequest(prefix: prefix(resolver + "/32"), gateway: .link(index: 5), interfaceIndex: 5, scoped: false)
        if gone { #expect(await eventually { has(rig, onLink) }) }
        #expect(await looks(rig))
        #expect(writes(rig, after: mark) == (gone ? [.add(onLink)] : []) && has(rig, gone ? onLink : hostProtection(resolver)))
        #expect(rig.status(a)?.engineState == .up)
        rig.routes.drop(lan)
        await rig.disconnect(a)
        #expect(await eventually { !rig.routes.rows.contains { $0.prefix == prefix(resolver + "/32") } })
    }

    @Test("another program's route at the key is left alone, and the VPN stays up")
    func foreignRoute() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let foreign = KernelRoute(prefix: prefix(resolver + "/32"), gateway: .address(address("192.0.2.9"), scope: 0), interfaceIndex: 4,
                                  flags: UInt32(RTF_UP | RTF_HOST | RTF_GATEWAY | RTF_STATIC))
        let mark = rig.routes.operations.count
        rig.routes.replace(RouteTableDouble.row(for: hostProtection(resolver)), with: foreign)
        changeRouter(rig)
        #expect(await looks(rig))
        #expect(writes(rig, after: mark).isEmpty && rig.routes.rows.contains(foreign) && rig.status(a)?.engineState == .up)
        rig.routes.drop(foreign)
        #expect(await eventually { has(rig, moved) })
        await end(rig, [a], default: other)
    }

    @Test("a write the kernel refuses leaves the journal as it was, and the next look makes it", arguments: [false, true])
    func refusedWrite(gone: Bool) async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        // The kernel keeps answering with a way outside the tunnel, so the VPN stays.
        if gone { outside(rig, resolver) }
        try await rig.connect(a, v4: [covering])
        let old = record(hostProtection(resolver))
        let write: RouteTableDouble.Operation = gone ? .add(moved) : .change(moved)
        rig.routes.fail(write, with: .timedOut)
        if gone {
            rig.routes.purge(interfaceIndex: 4)
            rig.routes.place(RouteTableDouble.row(for: other))
        } else { changeRouter(rig) }
        #expect(await eventually { rig.routes.operations.filter { $0 == write }.count >= 3 })
        #expect(await eventually { (try? rig.journaled(a)) == [old] })
        #expect(rig.network.snapshot.view.protections.map(\.record) == [old])
        #expect(rig.status(a)?.engineState == .up && rig.health == .active)
        rig.routes.fail(write, with: nil)
        #expect(await eventually { (try? rig.journaled(a)) == [record(moved)] })
        #expect(has(rig, moved))
        await end(rig, [a], default: other)
    }

    @Test("the old route goes while its change is under way: nothing of ours was written, so the next look adds it and the VPN stays",
          arguments: [false, true])
    func goesDuringChange(journaled: Bool) async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let table = rig.routes, old = RouteTableDouble.row(for: hostProtection(resolver)), mark = table.operations.count
        if journaled {
            // Right after the journal write, before the change is sent.
            nonisolated(unsafe) let fixture = rig.fixture
            table.onRoutes = { [weak table] in
                guard (try? fixture.journalEngine(a.lease))?.network?.protectionRoutes.contains(where: { $0.phase == .changing }) == true else { return }
                table?.drop(old)
            }
        } else {
            table.onChange = { [weak table] _ in table?.drop(old) }
        }
        changeRouter(rig)
        #expect(await eventually { (try? rig.journaled(a)) == [record(moved)] })
        table.onRoutes = nil
        #expect(await looks(rig))
        #expect(writes(rig, after: mark) == (journaled ? [.add(moved)] : [.change(moved), .add(moved)]))
        #expect(has(rig, moved) && rig.status(a)?.engineState == .up)
        await end(rig, [a], default: other)
    }

    @Test("a local network takes the VPN's only range: its server needs no protection meanwhile, and has it again before the range comes back")
    func rangeWithheld() async throws {
        let rig = try self.rig([]), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: ["203.0.113.0/25"])
        let snapshot = rig.fixture.harness.snapshot, tunnel = try rig.link("203.0.113.0/25", a)
        let own = hostProtection("203.0.113.1"), new = hostProtection("203.0.113.1", via: "192.0.2.254", index: 5)
        snapshot.lock.withLock { snapshot.lans = [prefix("203.0.113.0/24")] }
        // A resolver somewhere else: the Mac's list is not empty.
        set(rig, resolvers: ["192.0.2.53"])
        #expect(await eventually { !has(rig, tunnel) && !has(rig, own) })
        #expect(await eventually { (try? rig.journaled(a)) == [] })
        changeRouter(rig)
        #expect(await looks(rig))
        let mark = rig.routes.operations.count
        snapshot.lock.withLock { snapshot.lans = [] }
        #expect(await eventually { has(rig, tunnel) })
        #expect(writes(rig, after: mark) == [.add(new), .add(tunnel)])
        #expect(rig.status(a)?.engineState == .up)
        await end(rig, [a], default: other)
    }

    @Test("the address stays in a tunnel although the Mac has a way: the VPNs that cover it end, and only those", arguments: [false, true])
    func staysInTunnel(ambiguous: Bool) async throws {
        let rig = try self.rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: [covering])
        try await rig.connect(b, v4: ["203.0.113.128/25"])
        rig.routes.fail(.add(moved), with: .timedOut)
        rig.routes.purge(interfaceIndex: 4)
        rig.routes.place(RouteTableDouble.row(for: other))
        if ambiguous {
            rig.routes.place(RouteTableDouble.row(for: RouteRequest(
                prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.253")), interfaceIndex: 6, scoped: false)))
        }
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .routesUnverified)
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == .some(nil) })
        #expect(await looks(rig))
        #expect(rig.status(b)?.engineState == .up && rig.health == .active)
        #expect(!rig.routes.rows.contains { $0.prefix == prefix(resolver + "/32") || $0.prefix == prefix(covering) })
    }

    @Test("the kernel gives no answer for a covered address, again and again: not taken for safe, the VPN ends")
    func noAnswer() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        rig.routes.longestPrefixWith = nil
        try await rig.connect(a, v4: [covering])
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .routesUnverified)
        #expect(await eventually { rig.routes.rows == [RouteTableDouble.row(for: defaultRoute)] })
    }

    @Test("an IPv6 protection is not re-pointed by the look: the standing route stays, nothing is written, the VPN stays up")
    func ipv6Stays() async throws {
        let resolver = "2001:db8:5::53"
        let rig = try self.rig([resolver]), a = try rig.member(1, profileA)
        func way(_ router: String, _ index: UInt32) -> KernelRoute {
            RouteTableDouble.row(for: RouteRequest(prefix: prefix("::/0"), gateway: .address(address(router)), interfaceIndex: index, scoped: false))
        }
        rig.routes.place(way("2001:db8:fffe::1", 4))
        try await rig.connect(a, v4: [], v6: ["2001:db8:5::/64"])
        let held = try rig.journaled(a)
        #expect(held.map(\.destination) == [resolver + "/128"])
        let standing = RouteRequest(prefix: prefix(resolver + "/128"), gateway: .address(address("2001:db8:fffe::1")), interfaceIndex: 4, scoped: false)
        #expect(has(rig, standing))
        let mark = rig.routes.operations.count
        rig.routes.drop(way("2001:db8:fffe::1", 4))
        rig.routes.place(way("2001:db8:fffe::2", 5))
        #expect(await looks(rig))
        #expect(writes(rig, after: mark).isEmpty && has(rig, standing))
        #expect(try rig.journaled(a) == held && rig.status(a)?.engineState == .up)
    }

    /// The other tests set their own interval or none that comes.
    @Test("the helper looks every 5 seconds")
    func interval() {
        let harness = EngineHarness()
        let environment = EngineEnvironment(
            staging: harness.staging, interfaces: harness.interfaces, addresses: harness.addresses, directory: harness.directory,
            processes: harness.processes, channels: harness.channels, scheduler: TestScheduler())
        #expect(environment.routeCheckInterval == .seconds(5))
    }

    @Test("the Mac asks a VPN's own DNS server: the helper's host route into the tunnel is meant, another one in its place is not")
    func ownDNSServer() async throws {
        let rig = try self.rig([]), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let own = try rig.link(resolver + "/32", a), row = RouteTableDouble.row(for: own)
        // As a start of names leaves it.
        rig.routes.place(row)
        _ = rig.network.withSection { table in table.view.tunnelRoutes.append(.init(owner: a.lease.leaseID, route: own, dnsServer: true)) }
        set(rig, resolvers: [resolver])
        #expect(await looks(rig))
        #expect(rig.status(a)?.engineState == .up && rig.routes.rows.contains(row))
        // The same address and interface, another next hop.
        rig.routes.replace(row, with: KernelRoute(prefix: row.prefix, gateway: .address(address("192.0.2.9"), scope: 0),
                                                  interfaceIndex: row.interfaceIndex, flags: row.flags | UInt32(RTF_GATEWAY)))
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .routesUnverified)
    }

    @Test("another program's equal route comes just before ours: it is never taken as ours, and never deleted")
    func equalForeignRoute() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA), theirs = RouteTableDouble.row(for: moved)
        try await rig.connect(a, v4: [covering])
        let table = rig.routes, target = moved
        table.onAdd = { [weak table] request in if request == target, let table, !table.rows.contains(theirs) { table.place(theirs) } }
        rig.routes.purge(interfaceIndex: 4)
        rig.routes.place(RouteTableDouble.row(for: other))
        #expect(await eventually { rig.adds.contains(target) })
        #expect(await looks(rig))
        #expect(rig.status(a)?.engineState == .up && !rig.network.snapshot.view.protections.contains { $0.record == record(target) })
        await rig.disconnect(a)
        #expect(await looksEnded(rig, a))
        #expect(!rig.deletes.contains(target) && rig.routes.rows.contains(theirs))
    }

    /// The engine's teardown ran: its split route is gone.
    private func looksEnded(_ rig: MultiLeaseRig, _ member: Member) async -> Bool {
        await eventually { rig.status(member)?.engineState == .exited && !rig.routes.rows.contains { $0.prefix == prefix(covering) } }
    }

    @Test("an add that fails although the route is there proves no owner: it is not taken as ours and not deleted, and the VPN ends")
    func addWithoutOwner() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        rig.routes.writtenThenTimedOut = [moved]
        rig.routes.purge(interfaceIndex: 4)
        rig.routes.place(RouteTableDouble.row(for: other))
        #expect(await eventually { rig.status(a)?.engineState == .exited })
        #expect(rig.status(a)?.network?.failure == .routesUnverified)
        #expect(!rig.network.snapshot.view.protections.contains { $0.record == record(moved) })
        // Teardown keeps it, with the record that says it is not known.
        #expect(await looksEnded(rig, a))
        #expect(!rig.deletes.contains(moved) && has(rig, moved))
        #expect(try rig.journaled(a) == [record(moved).settled(.intent)])
    }

    @Test("the new DNS server's route is refused: the old one's stays until the new one stands")
    func refusedReplacement() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        // The kernel answers with a way outside the tunnel, so the VPN stays.
        outside(rig, "198.51.100.54")
        try await rig.connect(a, v4: [covering])
        let new = hostProtection("198.51.100.54"), mark = rig.routes.operations.count
        rig.routes.fail(.add(new), with: .timedOut)
        set(rig, resolvers: ["198.51.100.54"])
        #expect(await eventually { rig.routes.operations.filter { $0 == .add(new) }.count >= 3 })
        #expect(!writes(rig, after: mark).contains(.delete(hostProtection(resolver))) && has(rig, hostProtection(resolver)))
        rig.routes.fail(.add(new), with: nil)
        #expect(await eventually { (try? rig.journaled(a)) == [record(new)] })
        #expect(!has(rig, hostProtection(resolver)) && rig.status(a)?.engineState == .up)
        await end(rig, [a], default: defaultRoute)
    }

    @Test("a change whose result is not known ends the VPNs that need the route, and only those")
    func unknownResult() async throws {
        let rig = try self.rig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB), c = try rig.member(3, profileC)
        try await rig.connect(a, v4: [covering])
        try await rig.connect(b, v4: ["198.51.100.0/25"])
        try await rig.connect(c, v4: ["203.0.113.128/25"])
        let foreign = KernelRoute(prefix: prefix(resolver + "/32"), gateway: .address(address("192.0.2.9"), scope: 0), interfaceIndex: 4,
                                  flags: UInt32(RTF_UP | RTF_HOST | RTF_GATEWAY | RTF_STATIC))
        // Somebody else's route takes the place before the change is read back.
        let table = rig.routes, new = RouteTableDouble.row(for: moved)
        table.onRoutes = { [weak table] in table?.replace(new, with: foreign) }
        changeRouter(rig)
        for member in [a, b] {
            #expect(await eventually { rig.status(member)?.engineState == .exited })
            #expect(rig.status(member)?.network?.failure == .routesUnverified)
        }
        #expect(rig.status(c)?.engineState == .up && rig.routes.rows.contains(foreign))
    }

    @Test("the Mac asks other DNS servers: the new one is protected before the old one is let go; an empty list lets nothing go")
    func otherResolvers() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let mark = rig.routes.operations.count
        set(rig, resolvers: [])
        #expect(await looks(rig))
        #expect(writes(rig, after: mark).isEmpty && has(rig, hostProtection(resolver)))
        let new = hostProtection("198.51.100.54")
        set(rig, resolvers: ["198.51.100.54"])
        #expect(await eventually { (try? rig.journaled(a)) == [record(new)] })
        #expect(await looks(rig))
        #expect(writes(rig, after: mark) == [.add(new), .delete(hostProtection(resolver))])
        #expect(rig.network.snapshot.view.protections.map(\.record) == [record(new)] && rig.status(a)?.engineState == .up)
        await end(rig, [a], default: defaultRoute)
    }

    @Test("an old protection whose delete gets no answer: one try, no start meanwhile, the others follow the router; a row like it is not touched")
    func unansweredRemoval() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let old = hostProtection(resolver), new = hostProtection("198.51.100.54")
        rig.routes.fail(.delete(old), with: .timedOut)
        set(rig, resolvers: ["198.51.100.54"])
        #expect(await eventually { rig.health == .quiescing })
        rig.routes.fail(.delete(old), with: nil)
        #expect(try rig.journaled(a) == [record(old).settled(.removing), record(new)])
        let b = try rig.member(2, profileB)
        #expect(failureCode(rig.fixture.supervisor.start(try startRequest(b.lease, profile: b.profile, attempt: b.attempt, gateway: b.gateway),
                                                          connection: rig.fixture.connection, routeSlice: true)) == .quiescing)
        changeRouter(rig)
        let followed = record(hostProtection("198.51.100.54", via: "192.0.2.254", index: 5))
        #expect(await eventually { (try? rig.journaled(a)) == [record(old).settled(.removing), followed] })
        #expect(await looks(rig))
        #expect(rig.deletes.filter { $0 == old }.count == 1 && has(rig, old) && rig.status(a)?.engineState == .up)
        // Its key is empty: the record goes without another delete.
        rig.routes.drop(RouteTableDouble.row(for: old))
        #expect(await eventually { (try? rig.journaled(a)) == [followed] })
        #expect(rig.deletes.filter { $0 == old }.count == 1)
        await end(rig, [a], default: other)
    }

    @Test("two old protections have to go and one delete gets no answer: the other one goes, and the VPN stays", arguments: [resolver, "198.51.100.55"])
    func unansweredRemovalBesideAnother(failing: String) async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        set(rig, resolvers: [resolver, "198.51.100.55"])
        try await rig.connect(a, v4: [covering])
        let old = [resolver, "198.51.100.55"].map { hostProtection($0) }, open = hostProtection(failing), new = hostProtection("198.51.100.54")
        #expect(try rig.journaled(a) == old.map { record($0) })
        rig.routes.fail(.delete(open), with: .timedOut)
        set(rig, resolvers: ["198.51.100.54"])
        #expect(await eventually { (try? rig.journaled(a)) == [record(open).settled(.removing), record(new)] })
        #expect(await looks(rig))
        #expect(rig.health == .quiescing && rig.status(a)?.engineState == .up)
        #expect(old.allSatisfy { request in rig.deletes.filter { $0 == request }.count == 1 && has(rig, request) == (request == open) })
        rig.routes.drop(RouteTableDouble.row(for: open))
        #expect(await eventually { (try? rig.journaled(a)) == [record(new)] })
        await end(rig, [a], default: defaultRoute)
    }

    @Test("an address is needed again while the removal of its protection is open: no second route, and a new one once the key is empty")
    func neededAgainDuringRemoval() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        outside(rig, resolver)
        try await rig.connect(a, v4: [covering])
        let old = hostProtection(resolver), new = hostProtection("198.51.100.54")
        rig.routes.fail(.delete(old), with: .timedOut)
        set(rig, resolvers: ["198.51.100.54"])
        // `removing` is written before the delete, which must have failed by then.
        #expect(await eventually { rig.deletes.contains(old) && (try? rig.journaled(a)) == [record(old).settled(.removing), record(new)] })
        rig.routes.fail(.delete(old), with: nil)
        let mark = rig.routes.operations.count
        set(rig, resolvers: [resolver])
        #expect(await looks(rig))
        #expect(writes(rig, after: mark).isEmpty && has(rig, old) && rig.status(a)?.engineState == .up)
        rig.routes.drop(RouteTableDouble.row(for: old))
        #expect(await eventually { (try? rig.journaled(a)) == [record(old)] })
        #expect(has(rig, old) && !has(rig, new) && rig.status(a)?.engineState == .up)
        await end(rig, [a], default: defaultRoute)
    }

    @Test("a removal whose last journal writes fail: a later look prunes the record without another delete, and the others follow the router")
    func unwrittenRemoval() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        try await rig.connect(a, v4: [covering])
        let old = hostProtection(resolver), new = hostProtection("198.51.100.54")
        // Written: `intent` and `applied` of the new one, `removing` of the
        // old one. Not written: that it is gone, twice.
        rig.fixture.sandbox.fileSystem.inject(.rename, skip: 3, times: 2)
        set(rig, resolvers: ["198.51.100.54"])
        #expect(await eventually { rig.health == .quiescing && (try? rig.journaled(a)) == [record(new)] })
        #expect(rig.deletes.filter { $0 == old }.count == 1 && !has(rig, old))
        changeRouter(rig)
        #expect(await eventually { (try? rig.journaled(a)) == [record(hostProtection("198.51.100.54", via: "192.0.2.254", index: 5))] })
        #expect(rig.status(a)?.engineState == .up)
        await end(rig, [a], default: other)
    }

    @Test("an old protection that goes by itself during its removal is settled at once: the others follow the router and a new VPN starts")
    func removalOvertaken() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: [covering])
        let table = rig.routes, old = hostProtection(resolver), new = hostProtection("198.51.100.54")
        // After the new one: its check, the look before `removing`, and the one after.
        table.onRoutes = { [weak table] in
            guard let table else { return }
            let log = table.operations
            guard let added = log.lastIndex(of: .add(new)), log[added...].filter({ $0 == .routes }).count == 3 else { return }
            table.drop(RouteTableDouble.row(for: old))
        }
        set(rig, resolvers: ["198.51.100.54"])
        #expect(await eventually { (try? rig.journaled(a)) == [record(new)] })
        #expect(await looks(rig))
        #expect(!rig.deletes.contains(old) && rig.health == .active)
        changeRouter(rig)
        #expect(await eventually { (try? rig.journaled(a)) == [record(hostProtection("198.51.100.54", via: "192.0.2.254", index: 5))] })
        try await rig.connect(b, v4: ["203.0.113.128/25"])
        #expect(rig.status(a)?.engineState == .up && rig.status(b)?.engineState == .up)
        await end(rig, [b, a], default: other)
    }

    @Test("a VPN leaves and the delete of a protection that another one holds gets no answer: that one still follows the router")
    func unansweredRemovalAtRelease() async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA), b = try rig.member(2, profileB, gateway: "203.0.113.200")
        try await rig.connect(a, v4: [covering])
        try await rig.connect(b, v4: ["203.0.113.0/26"])
        let kept = hostProtection("203.0.113.1"), left = record(kept).settled(.removing)
        #expect(try rig.journaled(a) == [record(hostProtection(resolver)), record(kept)])
        rig.routes.fail(.delete(kept), with: .timedOut)
        await rig.disconnect(b)
        #expect(await eventually { rig.deletes.contains(kept) && (try? rig.journaled(a)) == [record(hostProtection(resolver)), left] })
        rig.routes.fail(.delete(kept), with: nil)
        changeRouter(rig)
        #expect(await eventually { (try? rig.journaled(a)) == [record(moved), left] })
        #expect(rig.status(a)?.engineState == .up && rig.health == .quiescing)
        rig.routes.drop(RouteTableDouble.row(for: kept))
        #expect(await eventually { (try? rig.journaled(a)) == [record(moved)] })
        await rig.disconnect(a)
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == .some(nil) })
        #expect(rig.routes.rows == [RouteTableDouble.row(for: other)] && rig.deletes.filter { $0 == kept }.count == 1)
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

    @Test("the Mac's router loses its own route after the connect: only the VPN whose route covers it ends")
    func routerCaptured() async throws {
        func row(_ text: String) -> KernelRoute {
            KernelRoute(prefix: prefix(text), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP))
        }
        let rig = try MultiLeaseRig(routeCheckInterval: interval), host = row("192.0.2.1/32")
        rig.routes.place(row("192.0.0.0/8"))
        rig.routes.place(host)
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["192.0.0.0/16", "203.0.113.128/25"])
        try await rig.connect(b, v4: ["198.51.100.0/25"])
        #expect(rig.status(a)?.network?.installedRouteCount == 2 && rig.status(b)?.engineState == .up)
        let dumps = rig.routes.operations.filter { $0 == .routes }.count
        #expect(await eventually { rig.routes.operations.filter { $0 == .routes }.count >= dumps + 12 })
        #expect(rig.status(a)?.engineState == .up, "the host route proves the way")
        rig.routes.drop(host)
        #expect(await eventually { rig.status(a)?.exitReason == .networkApplyFailed })
        #expect(rig.status(a)?.network?.failure == .routesUnverified && rig.status(b)?.engineState == .up)
        #expect(await eventually { !rig.routes.rows.contains { $0.prefix == prefix("192.0.0.0/16") } })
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

    @Test("a route the user adds is installed, also when the gateway reports none, and taken over from another VPN; a reconnect keeps it")
    func added() async throws {
        let rig = try MultiLeaseRig()
        let a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connect(a, v4: ["198.51.100.0/24"])
        let status = try #require(try await rig.connect(b, v4: [], added: ["198.51.100.0/24", "203.0.113.128/25"]))
        #expect(status.engineState == .up && status.network?.installedRouteCount == 1)
        #expect(status.network?.addedRoutes == [prefix("198.51.100.0/24"), prefix("203.0.113.128/25")])
        #expect(status.network?.skipped == [.owned(prefix("198.51.100.0/24"), by: profileA)])
        await rig.disconnect(a)
        let taken = RouteTableDouble.row(for: try rig.link("198.51.100.0/24", b))
        #expect(await eventually { rig.routes.rows.contains(taken) })

        let runner = try #require(rig.runners[b.lease.leaseID]), adds = rig.adds
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(b)?.engineState == .reconnecting })
        runner.push(.metadata(try rig.metadata(b, v4: [])))
        #expect(await eventually { rig.status(b)?.engineState == .up })
        #expect(rig.adds == adds && rig.status(b)?.network?.addedRoutes.count == 2)
        await rig.disconnect(b)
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

extension MultiLeaseRig {
    /// As `connect`, for an OpenVPN profile: the server's name is the same for
    /// every member, its address is the member's.
    @discardableResult
    fileprivate func connectOpenVPN(_ member: Member, _ transport: OpenVPN.Transport, v4: [String]) async throws -> FakeRunner {
        let index = fixture.harness.processes.launches.count
        let digest = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)))
        let request = try EngineStartOpenVPNRequest(
            profileID: member.profile, leaseID: member.lease.leaseID, capability: LeaseCapability(copying: member.lease.capabilityBytes),
            attemptID: member.attempt, server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: transport,
            gatewayAddress: member.gateway, trustDigest: digest, excludedRoutes: [])
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        defer { close(ends[0]) }
        let channel = try #require(RunnerChannelEnd(taking: FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)))
        guard case .success = fixture.supervisor.startOpenVPN(
            request, channel: channel, connection: fixture.connection, before: .now + .seconds(60)) else { throw LeaseTestError.unexpectedBody }
        let runner = try #require(await fixture.launchedRunner(index))
        runners[member.lease.leaseID] = runner
        #expect(await eventually { runner.receivedOpenVPNStart != nil })
        let start = try #require(runner.receivedOpenVPNStart)
        #expect(start.transport == transport && start.gatewayAddress == member.gateway && start.attemptID == member.attempt)
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(member, v4: v4)))
        #expect(await eventually { [.up, .exited].contains(status(member)?.engineState) })
        return runner
    }
}

/// OpenVPN connects to one address for a whole attempt, and its own reconnect
/// goes to the same one.
extension RouterChangeTests {
    @Test("OpenVPN: the routes to its server and to a covered resolver follow the Mac, in place", arguments: [OpenVPN.Transport.udp, .tcp])
    func openVPNNewRouter(transport: OpenVPN.Transport) async throws {
        let rig = try self.rig(), a = try rig.member(1, profileA)
        let server = hostProtection("203.0.113.1", via: "192.0.2.254", index: 5)
        try await rig.connectOpenVPN(a, transport, v4: [covering, "203.0.113.0/25"])
        #expect(has(rig, hostProtection("203.0.113.1")) && has(rig, hostProtection(resolver)))
        let mark = rig.routes.operations.count
        changeRouter(rig)
        #expect(await eventually {
            let held = (try? rig.journaled(a)) ?? []
            return held.count == 2 && held.contains(record(server)) && held.contains(record(moved))
        })
        #expect(await looks(rig))
        let written = writes(rig, after: mark)
        #expect(written.count == 2 && Set(written) == [.change(server), .change(moved)])
        #expect(has(rig, server) && has(rig, moved) && rig.status(a)?.engineState == .up)
        await end(rig, [a], default: other)
    }

    @Test("OpenVPN reconnects by itself meanwhile: its server has its route on the new network, and the same connection comes up again",
          arguments: [OpenVPN.Transport.udp, .tcp], [false, true])
    func openVPNWhileReconnecting(transport: OpenVPN.Transport, oldNetworkFirst: Bool) async throws {
        let rig = try self.rig([]), a = try rig.member(1, profileA), ranges = ["203.0.113.0/25"]
        let runner = try await rig.connectOpenVPN(a, transport, v4: ranges)
        let old = hostProtection("203.0.113.1"), new = hostProtection("203.0.113.1", via: "192.0.2.254", index: 5)
        let tunnel = try rig.link("203.0.113.0/25", a)
        #expect(try rig.journaled(a) == [record(old)])
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(a)?.engineState == .reconnecting })
        let mark = rig.routes.operations.count
        if oldNetworkFirst {
            rig.routes.purge(interfaceIndex: 4)
            #expect(await looks(rig))
            #expect(writes(rig, after: mark).isEmpty && rig.status(a)?.engineState == .reconnecting)
            rig.routes.place(RouteTableDouble.row(for: other))
        } else { changeRouter(rig) }
        #expect(await eventually { (try? rig.journaled(a)) == [record(new)] })
        #expect(has(rig, new) && has(rig, tunnel) && rig.status(a)?.engineState == .reconnecting)
        runner.push(.metadata(try rig.metadata(a, v4: ranges)))
        #expect(await eventually { rig.status(a)?.engineState == .up })
        #expect(await looks(rig))
        #expect(writes(rig, after: mark) == [oldNetworkFirst ? .add(new) : .change(new)])
        #expect(rig.status(a)?.engineState == .up && has(rig, tunnel))
        await end(rig, [a], default: other)
    }

    @Test("two OpenVPN connections to two addresses of one server: each address keeps a route of its own",
          arguments: [OpenVPN.Transport.udp, .tcp])
    func openVPNTwoAddresses(transport: OpenVPN.Transport) async throws {
        let rig = try self.rig([]), a = try rig.member(1, profileA), b = try rig.member(2, profileB)
        try await rig.connectOpenVPN(a, transport, v4: ["203.0.113.0/25"])
        try await rig.connectOpenVPN(b, transport, v4: ["198.51.100.0/25"])
        let first = hostProtection("203.0.113.1", via: "192.0.2.254", index: 5), second = hostProtection("203.0.113.2", via: "192.0.2.254", index: 5)
        // The first one's range has both addresses.
        #expect(has(rig, hostProtection("203.0.113.1")) && has(rig, hostProtection("203.0.113.2")))
        let mark = rig.routes.operations.count
        changeRouter(rig)
        #expect(await eventually { has(rig, first) && has(rig, second) })
        #expect(await looks(rig))
        let written = writes(rig, after: mark)
        #expect(written.count == 2 && Set(written) == [.change(first), .change(second)])
        #expect(rig.status(a)?.engineState == .up && rig.status(b)?.engineState == .up)
        await end(rig, [a, b], default: other)
    }

    @Test("the next attempt takes another address of the server, on the new network: only that one has a route",
          arguments: [OpenVPN.Transport.udp, .tcp])
    func openVPNNextAddress(transport: OpenVPN.Transport) async throws {
        let rig = try self.rig([]), a = try rig.member(1, profileA)
        let runner = try await rig.connectOpenVPN(a, transport, v4: ["203.0.113.0/25"])
        runner.push(.reconnecting)
        #expect(await eventually { rig.status(a)?.engineState == .reconnecting })
        changeRouter(rig)
        #expect(await eventually { has(rig, hostProtection("203.0.113.1", via: "192.0.2.254", index: 5)) })
        await rig.disconnect(a)
        #expect(await eventually { rig.routes.rows == [RouteTableDouble.row(for: other)] })
        #expect(await eventually { (try? rig.fixture.journalEngine(a.lease)) == .some(nil) })

        let next = Member(n: 3, lease: a.lease, profile: a.profile, attempt: attempt(3), gateway: address("203.0.113.3"), host: a.host)
        try await rig.connectOpenVPN(next, transport, v4: ["203.0.113.0/25"])
        #expect(rig.status(next)?.engineState == .up)
        #expect(try rig.journaled(next) == [record(hostProtection("203.0.113.3", via: "192.0.2.254", index: 5))])
        #expect(!rig.routes.rows.contains { $0.prefix == prefix("203.0.113.1/32") })
        await end(rig, [next], default: other)
    }
}
