import Darwin
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// What the installed helper can change on this Mac, and that it leaves the
/// routes and the DNS store alone for a VPN that asks for nothing.
struct ProductionNetworkAccessTests {
    @Test("the installed helper has the real route table, guard table, network snapshot and DNS store, and writes the format with routes")
    func productionSeams() {
        let environment = EngineEnvironment.production(runnerSource: "/nonexistent")
        #expect(environment.routes is POSIXRouteTable)
        #expect(environment.guardTable is SystemResolverGuardTable)
        #expect(environment.networkSnapshot is SystemNetworkSnapshotReader)
        let session = environment.resolverStore()
        defer { session.close() }
        #expect(session is SystemResolverStoreSession)
        #expect(PrivilegedIPCWireContract.supportedProtocolVersions.contains(PrivilegedIPCWireContract.routeSliceProtocolVersion))
        #expect(LeaseJournalFormat.production == .routeSlice)
    }

    /// Why a VPN has nothing to set.
    enum Nothing: CaseIterable, Sendable { case sentNone, switchedOff }

    @Test("VPNs without routes and names connect side by side, disconnect and are recovered without one write to the route table or DNS",
          arguments: Nothing.allCases)
    func nothingIsWritten(why: Nothing) async throws {
        let mac = QuietMac(), fixture = try mac.fixture()
        let first = try fixture.lease(profileA, 1), second = try fixture.lease(profileB, 2)
        try await mac.connect(fixture, first, profileA, 1, "198.51.100.200", why)
        try await mac.connect(fixture, second, profileB, 2, "198.51.100.201", why)
        #expect(mac.unchanged(fixture.harness))
        // One beside the other.
        _ = fixture.stop(first, profileA, attempt(1))
        #expect(await eventually { (try? fixture.journalEngine(first)) == .some(nil) })
        #expect(try fixture.journalEngine(second) != nil)
        #expect(mac.status(fixture, second, profileB, 2)?.engineState == .up)
        #expect(mac.unchanged(fixture.harness))

        // The next helper clears what this one left in the journal.
        let next = EngineHarness()
        next.routes.place(QuietMac.defaultRoute)
        var environment = next.environment()
        mac.addDNS(to: &environment)
        let coordinator = LeaseCoordinator(
            root: fixture.sandbox.root, expectedOwnerUID: getuid(), random: fixture.sandbox.random,
            fileSystem: fixture.sandbox.fileSystem, engineEnvironment: environment
        )
        #expect(await eventually { (try? fixture.journalEngine(second)) == .some(nil) })
        #expect(mac.unchanged(next) && mac.unchanged(fixture.harness))
        withExtendedLifetime(coordinator) {}
    }

    @Test("names that nobody approved are held: the VPN is up with its routes, and nothing is written to DNS, also not at the end")
    func unapprovedNames() async throws {
        let mac = QuietMac(), fixture = try mac.fixture()
        let lease = try fixture.lease(profileA, 1)
        try await mac.connect(fixture, lease, profileA, 1, "198.51.100.200", nil)
        let network = try #require(mac.status(fixture, lease, profileA, 1)?.network)
        #expect(network.dns == .publicationHeld && network.installedRouteCount == 1)
        // The pushed range, and nothing else, on the VPN's own interface.
        let index = try #require(FakeInterfacePresence.distinctIndex("utun256"))
        let added = fixture.harness.routes.rows.filter { $0 != QuietMac.defaultRoute }
        #expect(added.map(\.prefix.rawValue) == ["198.51.100.0/25"] && added.map(\.interfaceIndex) == [index])
        #expect(fixture.harness.routes.rows.contains(QuietMac.defaultRoute))
        #expect(mac.dnsWrites == 0 && mac.store.keys.isEmpty)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { (try? fixture.journalEngine(lease)) == .some(nil) })
        #expect(mac.dnsWrites == 0 && mac.store.keys.isEmpty)
        #expect(fixture.harness.routes.rows == [QuietMac.defaultRoute])
    }
}

/// A Mac with one default route and an empty DNS store; it counts writes.
private final class QuietMac: Sendable {
    static let defaultRoute = RouteTableDouble.row(for: RouteRequest(
        prefix: IPPrefix(rawValue: "0.0.0.0/0")!, gateway: .address(IPAddressLiteral(rawValue: "192.0.2.1")!), interfaceIndex: 4, scoped: false))
    let store = ResolverStoreDouble()
    let guards = GuardTableDouble()
    private let sessions = Locked<[ResolverStoreDouble.Session]>([])

    func addDNS(to environment: inout EngineEnvironment) {
        environment.resolverStore = { [store, sessions] in
            let session = store.session()
            sessions.update { $0.append(session) }
            return session
        }
        environment.guardTable = guards
    }

    func fixture() throws -> EngineFixture {
        let fixture = try EngineFixture(configure: { self.addDNS(to: &$0) })
        fixture.harness.presence.useDistinctIndices()
        // As the kernel does: an interface that goes away takes its routes with it.
        let routes = fixture.harness.routes
        fixture.harness.interfaces.onClose = { if let index = FakeInterfacePresence.distinctIndex($0) { routes.purge(interfaceIndex: index) } }
        fixture.harness.routes.place(Self.defaultRoute)
        return fixture
    }

    /// Every add or remove that was tried, in the DNS store and the guards.
    var dnsWrites: Int {
        sessions.value.reduce(guards.installs + guards.removes) { $0 + $1.adds + $1.removes }
    }

    /// The table was at most read, and nothing about DNS was written.
    func unchanged(_ harness: EngineHarness) -> Bool {
        let onlyRead = harness.routes.operations.allSatisfy {
            switch $0 {
            case .get, .routes: true
            case .add, .change, .delete: false
            }
        }
        return onlyRead && harness.routes.rows == [Self.defaultRoute] && dnsWrites == 0 && store.keys.isEmpty && guards.rows.isEmpty
    }

    func status(_ fixture: EngineFixture, _ lease: CreatedLease, _ profile: ProfileID, _ n: Int) -> EngineStatusResult? {
        let answer = lease.capabilityBytes.withUnsafeBytes {
            fixture.supervisor.status(profileID: profile, leaseID: lease.leaseID, attemptID: attempt(n), capability: $0, routeSliceSession: true)
        }
        guard case .success(let status) = answer else { return nil }
        return status
    }

    /// Connects one VPN as the app does. Nil: the server's routes and names
    /// are wanted, and nobody approved the names.
    func connect(_ fixture: EngineFixture, _ lease: CreatedLease, _ profile: ProfileID, _ n: Int, _ address: String,
                 _ why: ProductionNetworkAccessTests.Nothing?) async throws {
        let index = fixture.harness.processes.launches.count, wanted = why != .switchedOff, sent = why != .sentNone
        guard case .success = fixture.supervisor.start(
            try startRequest(lease, profile: profile, attempt: attempt(n), usesNames: wanted, usesRoutes: wanted),
            connection: fixture.connection, routeSlice: true) else { throw LeaseTestError.unexpectedBody }
        let runner = try #require(await fixture.launchedRunner(index))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: address)!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
            ipv6: nil, mtu: 1_400, dnsServers: sent ? [IPAddressLiteral(rawValue: "198.51.100.53")!] : [], defaultDomain: nil,
            splitDNSDomains: sent ? [DNSDomain(rawValue: "corp.test")!] : [],
            ipv4SplitInclude: sent ? [IPPrefix(rawValue: "198.51.100.0/25")!] : [], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: fixtureGateway, overflow: [])))
        #expect(await eventually { self.status(fixture, lease, profile, n)?.engineState == .up })
        let network = try #require(status(fixture, lease, profile, n)?.network)
        #expect(network.failure == nil && network.protectionRouteCount == 0)
        if why != nil { #expect(network.installedRouteCount == 0) }
    }
}
