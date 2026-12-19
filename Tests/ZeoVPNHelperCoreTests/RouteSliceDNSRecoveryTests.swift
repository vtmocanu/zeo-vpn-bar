import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// M3 D1d: helper-start recovery of resolver and guard records (journal v6).
// Doubles only; values are synthetic documentation addresses.

private let recordedAttempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000006")!
private let token = String(repeating: "a1", count: 16)
private let key = ResolverKey(token: token)!
private let guardPrefix = "192.0.2.52/31"
private let guardRoute = GuardRoute(prefix: IPPrefix(rawValue: guardPrefix)!, loopbackIndex: 1)!

private func protectionText() -> String {
    "{\"destination\":\"203.0.113.9/32\",\"gateway\":\"192.0.2.1\",\"gatewayKind\":\"address\",\"gatewayScope\":0,"
        + "\"interfaceIndex\":4,\"phase\":\"applied\",\"scoped\":true}"
}

private func protectionRoute() -> LeaseJournalSnapshot.ProtectionRoute {
    .init(destination: "203.0.113.9/32", gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: 4, scoped: true, phase: .applied)
}

/// A v6 journal: one lease whose engine the previous helper left with a
/// resolver record, a guard record and, optionally, a protection route.
private func journal(resolverPhase: String? = "published", guardPhase: String? = "applied", protection: Bool = true,
                     guardPrefix: String = guardPrefix) -> String {
    var members: [String] = ["\"protectionRoutes\":[\(protection ? protectionText() : "")]"]
    if let resolverPhase {
        members.append("\"resolvers\":[{\"digest\":\"\(String(repeating: "0f", count: 32))\",\"phase\":\"\(resolverPhase)\",\"token\":\"\(token)\"}]")
    }
    if let guardPhase {
        members.append("\"guards\":[{\"loopbackIndex\":1,\"phase\":\"\(guardPhase)\",\"prefix\":\"\(guardPrefix)\"}]")
    }
    let engine = "{\"attemptID\":\"\(recordedAttempt.rawValue)\",\"engineGID\":34000,\"engineUID\":34000,\"interfaceUnit\":256,"
        + "\"network\":{\(members.joined(separator: ","))}}"
    let lease = "{\"createOperationID\":\"\(operationID(1).rawValue)\",\"engine\":\(engine),\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\","
        + "\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"}"
    return "{\"leases\":[\(lease)],\"mode\":\"active\",\"schemaVersion\":6,\"tombstones\":[]}"
}

private struct Rig {
    let harness = EngineHarness()
    let store = ResolverStoreDouble()
    let guards = GuardTableDouble()

    /// Starts a helper on `text`. `available` false keeps the production
    /// defaults: no store session and no guard table.
    func start(_ text: String, available: Bool = true,
               session: (@Sendable () -> any ResolverStoreSession)? = nil) throws -> (LeaseStoreSandbox, LeaseCoordinator) {
        let sandbox = try LeaseStoreSandbox()
        try sandbox.prepareRoot()
        try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + syntheticLeaseID(1).rawValue)
        try sandbox.writeJournal(text)
        var environment = harness.environment()
        if available {
            let store = store
            environment.resolverStore = session ?? { store.session() }
            environment.guardTable = guards
        }
        let coordinator = LeaseCoordinator(root: sandbox.root, expectedOwnerUID: getuid(), random: sandbox.random,
                                           fileSystem: sandbox.fileSystem, engineEnvironment: environment)
        return (sandbox, coordinator)
    }
}

@Suite("Route slice: DNS records at helper start")
struct RouteSliceDNSRecoveryTests {
    #if ZEOVPN_ROUTE_SLICE
    @Test("an absent resolver key is pruned, the applied guard removed and verified, then protections and the engine clear")
    func everythingClears() throws {
        let rig = Rig()
        rig.guards.add(GuardTableDouble.row(guardRoute))
        try rig.harness.routes.add(try #require(protectionRoute().request))
        let (sandbox, coordinator) = try rig.start(journal())
        #expect(rig.guards.rows.isEmpty && rig.guards.removes == 1)
        #expect(rig.harness.routes.rows.isEmpty)
        #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
        #expect(coordinator.currentHealth().mode == .active)
    }

    @Test("a resolver key still present is held: nothing is deleted and the record, guards and protections stay")
    func presentKeyHolds() throws {
        let rig = Rig()
        rig.store.foreignUpdate(key, to: .unreadable)
        rig.guards.add(GuardTableDouble.row(guardRoute))
        try rig.harness.routes.add(try #require(protectionRoute().request))
        let (sandbox, coordinator) = try rig.start(journal())
        #expect(rig.store.value(key) == .unreadable)
        #expect(rig.guards.rows.count == 1 && rig.guards.removes == 0)
        #expect(rig.harness.routes.rows.count == 1)
        let network = try #require(try journalSnapshot(sandbox).leases.first?.engine?.network)
        #expect(network.resolvers?.map(\.token) == [token] && network.guards?.map(\.prefix) == [guardPrefix])
        #expect(network.protectionRoutes == [protectionRoute()])
        #expect(coordinator.currentHealth().mode == .quiescing)
        let other = try createLease(coordinator, profileB, operationID(2))
        #expect(coordinator.reserveEngine(EngineIntent(leaseID: other.leaseID, attemptID: attempt(1), interfaceUnit: 257, uid: 34_001, gid: 34_001)) == .leaseUnavailable)
    }

    @Test("with no store session or guard table (the defaults), every record, protection and the engine survive")
    func unavailableHolds() throws {
        let rig = Rig()
        try rig.harness.routes.add(try #require(protectionRoute().request))
        let (sandbox, coordinator) = try rig.start(journal(), available: false)
        let network = try #require(try journalSnapshot(sandbox).leases.first?.engine?.network)
        #expect(network.resolvers?.count == 1 && network.guards?.count == 1 && network.protectionRoutes.count == 1)
        #expect(rig.harness.routes.rows.count == 1)
        #expect(coordinator.currentHealth().mode == .quiescing)
    }

    @Test("guards only (the resolver already gone) with no table: the guard and protections survive")
    func guardWithoutTableHolds() throws {
        let rig = Rig()
        let (sandbox, _) = try rig.start(journal(resolverPhase: nil), available: false)
        let network = try #require(try journalSnapshot(sandbox).leases.first?.engine?.network)
        #expect(network.resolvers == nil && network.guards?.map(\.phase) == [.applied] && network.protectionRoutes.count == 1)
    }

    @Test("a foreign row at the guard's key is held; the resolver record is already pruned and stays so")
    func foreignGuardHolds() throws {
        let rig = Rig()
        rig.guards.add(GuardTableDouble.row(guardRoute, flags: UInt32(RTF_UP | RTF_STATIC | RTF_REJECT)))
        let (sandbox, coordinator) = try rig.start(journal())
        #expect(rig.guards.rows.count == 1 && rig.guards.removes == 0)
        let network = try #require(try journalSnapshot(sandbox).leases.first?.engine?.network)
        #expect(network.resolvers == nil && network.guards?.map(\.phase) == [.applied] && network.protectionRoutes.count == 1)
        #expect(coordinator.currentHealth().mode == .quiescing)
    }

    @Test("an unreadable route dump holds the guard; nothing is assumed absent")
    func unreadableDumpHolds() throws {
        let rig = Rig()
        rig.guards.failDumps = 100
        let (sandbox, _) = try rig.start(journal())
        let network = try #require(try journalSnapshot(sandbox).leases.first?.engine?.network)
        #expect(network.guards?.count == 1 && network.protectionRoutes.count == 1)
    }

    @Test("an intent guard with nothing at its key is pruned without a delete")
    func intentGuardPruned() throws {
        let rig = Rig()
        let (sandbox, coordinator) = try rig.start(journal(resolverPhase: "intent", guardPhase: "intent", protection: false))
        #expect(rig.guards.removes == 0)
        #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
        #expect(coordinator.currentHealth().mode == .active)
    }
    #endif
}

@Suite("Resolver journal mapping")
struct ResolverJournalMappingTests {
    private func network(resolvers: [LeaseJournalSnapshot.Resolver]?, guards: [LeaseJournalSnapshot.Guard]?)
        -> LeaseJournalSnapshot.Network {
        var network = LeaseJournalSnapshot.Network(protectionRoutes: [])
        network.resolvers = resolvers
        network.guards = guards
        return network
    }

    private let resolver = LeaseJournalSnapshot.Resolver(token: token, digest: String(repeating: "0f", count: 32), phase: .published)
    private let guardRecord = LeaseJournalSnapshot.Guard(prefix: guardPrefix, loopbackIndex: 1, phase: .applied)

    @Test("no DNS members is confirmed absent; records map both ways")
    func roundTrip() {
        #expect(ResolverJournalMapping.read(nil) == .absent)
        #expect(ResolverJournalMapping.read(network(resolvers: nil, guards: nil)) == .absent)
        let read = ResolverJournalMapping.read(network(resolvers: [resolver], guards: [guardRecord]))
        let expected = ResolverLifecycleRecord(guards: [GuardRecord(route: guardRoute, phase: .applied)],
                                               resolver: ResolverRecord(key: key, digest: resolver.digest, phase: .published))
        #expect(read == .records(expected))
        let back = ResolverJournalMapping.journal(expected)
        #expect(back.resolvers == [resolver] && back.guards == [guardRecord])
        #expect(ResolverJournalMapping.journal(nil).resolvers == nil && ResolverJournalMapping.journal(nil).guards == nil)
    }

    @Test("a member that cannot map is unmappable, never absent")
    func unmappable() {
        let badToken = LeaseJournalSnapshot.Resolver(token: "AB", digest: resolver.digest, phase: .published)
        #expect(ResolverJournalMapping.read(network(resolvers: [badToken], guards: nil)) == .unmappable)
        #expect(ResolverJournalMapping.read(network(resolvers: [resolver, resolver], guards: nil)) == .unmappable)
        let badGuard = LeaseJournalSnapshot.Guard(prefix: "192.0.2.53/31", loopbackIndex: 1, phase: .applied)
        #expect(ResolverJournalMapping.read(network(resolvers: nil, guards: [badGuard])) == .unmappable)
        let badIndex = LeaseJournalSnapshot.Guard(prefix: guardPrefix, loopbackIndex: 0, phase: .applied)
        #expect(ResolverJournalMapping.read(network(resolvers: nil, guards: [badIndex])) == .unmappable)
    }

    @Test("the coordinator answers attemptMismatch for another attempt, never absent")
    func mismatch() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        #expect(fixture.coordinator.dnsRecords(leaseID: lease.leaseID, attemptID: attempt(1)) == .attemptMismatch)
        let reservation = EngineIntent(leaseID: lease.leaseID, attemptID: attempt(1), interfaceUnit: 256, uid: 34_000, gid: 34_000)
        #expect(fixture.coordinator.reserveEngine(reservation) == .reserved)
        #expect(fixture.coordinator.dnsRecords(leaseID: lease.leaseID, attemptID: attempt(1)) == .absent)
        #expect(fixture.coordinator.dnsRecords(leaseID: lease.leaseID, attemptID: attempt(2)) == .attemptMismatch)
    }
}

#if ZEOVPN_ROUTE_SLICE
private let foreignKey = ResolverKey(token: String(repeating: "b2", count: 16))!

/// M3 D2a: the one-time unrecorded helper-key report after startup recovery.
@Suite("Route slice: unrecorded resolver keys at helper start")
struct RouteSliceUnrecordedKeyTests {
    @Test("a key no record names is reported and kept; a held record's key is excluded and kept")
    func heldKeyExcluded() throws {
        let rig = Rig()
        rig.store.foreignUpdate(key, to: .unreadable)
        rig.store.foreignUpdate(foreignKey, to: .unreadable)
        rig.guards.add(GuardTableDouble.row(guardRoute))
        let (sandbox, coordinator) = try rig.start(journal())
        #expect(coordinator.engineSupervisor.unrecordedResolverKeys == .keys([foreignKey]))
        #expect(rig.store.keys == [key, foreignKey])
        #expect(try journalSnapshot(sandbox).leases.first?.engine != nil)
    }

    @Test("after every record cleared, the check succeeds: empty, or naming what is left, deleting nothing")
    func afterClearing() throws {
        for foreign in [false, true] {
            let rig = Rig()
            if foreign { rig.store.foreignUpdate(foreignKey, to: .unreadable) }
            rig.guards.add(GuardTableDouble.row(guardRoute))
            try rig.harness.routes.add(try #require(protectionRoute().request))
            let (sandbox, coordinator) = try rig.start(journal())
            #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
            #expect(coordinator.engineSupervisor.unrecordedResolverKeys == .keys(foreign ? [foreignKey] : []))
            #expect(rig.store.keys == (foreign ? [foreignKey] : []))
        }
    }

    @Test("a degraded journal makes no claims: unavailable, and nothing is deleted")
    func degradedJournal() throws {
        let rig = Rig()
        rig.store.foreignUpdate(foreignKey, to: .unreadable)
        let (_, coordinator) = try rig.start("{")
        #expect(coordinator.engineSupervisor.unrecordedResolverKeys == .unavailable)
        #expect(rig.store.keys == [foreignKey])
    }

    @Test("a record that cannot be interpreted (refused by the decoder, so the journal degrades) makes the check unavailable")
    func uninterpretableRecord() throws {
        let rig = Rig()
        rig.store.foreignUpdate(foreignKey, to: .unreadable)
        let (_, coordinator) = try rig.start(journal(guardPrefix: "192.0.2.52/32"))
        #expect(coordinator.engineSupervisor.unrecordedResolverKeys == .unavailable)
        #expect(rig.store.keys == [foreignKey])
    }

    @Test("a store that cannot list keys, or none at all, is unavailable; the journal itself is trusted")
    func storeUnavailable() throws {
        let failing = Rig()
        let store = failing.store
        failing.guards.add(GuardTableDouble.row(guardRoute))
        let (failedSandbox, refused) = try failing.start(journal(), session: {
            let session = store.session()
            session.failNext = .unavailable
            return session
        })
        #expect(try journalSnapshot(failedSandbox).leases.first?.engine != nil)
        #expect(refused.engineSupervisor.unrecordedResolverKeys == .unavailable)
        let (defaultSandbox, defaults) = try Rig().start(journal(), available: false)
        #expect(try journalSnapshot(defaultSandbox).leases.first?.engine != nil)
        #expect(defaults.engineSupervisor.unrecordedResolverKeys == .unavailable)
    }

    @Test("production wires the system store session and guard table in route-slice builds")
    func productionWiring() {
        let environment = EngineEnvironment.production(runnerSource: "/nonexistent")
        #expect(environment.guardTable is SystemResolverGuardTable)
        let session = environment.resolverStore()
        defer { session.close() }
        #expect(session is SystemResolverStoreSession)
    }
}
#endif
