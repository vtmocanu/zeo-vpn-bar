import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Engine teardown and helper-start recovery with protection routes (route
// slice S5b-2). Doubles only; values are synthetic documentation addresses.

private typealias Route = LeaseJournalSnapshot.ProtectionRoute
private let recordedAttempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000005")!

private func route(_ destination: String = "203.0.113.9/32", phase: String = "applied") -> String {
    "{\"destination\":\"\(destination)\",\"gateway\":\"192.0.2.1\",\"gatewayKind\":\"address\",\"gatewayScope\":0,"
        + "\"interfaceIndex\":4,\"phase\":\"\(phase)\",\"scoped\":true}"
}

private func protectionRoute(_ destination: String = "203.0.113.9/32") -> Route {
    Route(destination: destination, gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: 4, scoped: true, phase: .applied)
}

/// One lease whose engine the previous helper left, with optional routes.
private func journal(version: Int, routes: [String]?) -> String {
    let network = routes.map { ",\"network\":{\"protectionRoutes\":[\($0.joined(separator: ","))]}" } ?? ""
    let engine = "{\"attemptID\":\"\(recordedAttempt.rawValue)\",\"engineGID\":34000,\"engineUID\":34000,\"interfaceUnit\":256\(network)}"
    let lease = "{\"createOperationID\":\"\(operationID(1).rawValue)\",\"engine\":\(engine),\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\","
        + "\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"}"
    return "{\"leases\":[\(lease)],\"mode\":\"active\",\"schemaVersion\":\(version),\"tombstones\":[]}"
}

private func start(_ text: String, _ harness: EngineHarness) throws -> (LeaseStoreSandbox, LeaseCoordinator) {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + syntheticLeaseID(1).rawValue)
    try sandbox.writeJournal(text)
    let coordinator = LeaseCoordinator(root: sandbox.root, expectedOwnerUID: getuid(), random: sandbox.random,
                                       fileSystem: sandbox.fileSystem, engineEnvironment: harness.environment())
    return (sandbox, coordinator)
}

/// The schema version actually on disk (decoding normalizes it in memory).
private func writtenVersion(_ sandbox: LeaseStoreSandbox) throws -> Int? {
    let data = try Data(contentsOf: URL(fileURLWithPath: sandbox.journalPath))
    return (try JSONSerialization.jsonObject(with: data) as? [String: Any])?["schemaVersion"] as? Int
}

private func intent(_ lease: CreatedLease, unit: Int = 257, uid: UInt32 = 34_001) -> EngineIntent {
    EngineIntent(leaseID: lease.leaseID, attemptID: attempt(1), interfaceUnit: unit, uid: uid, gid: uid)
}

@Suite("Route slice: engine teardown and recovery with protection routes")
struct RouteSliceTeardownTests {
    #if ZEOVPN_ROUTE_SLICE
    @Test("at helper start an applied route that still matches is removed and the record cleared")
    func startupRemovesAppliedRoute() throws {
        let harness = EngineHarness()
        try harness.routes.add(try #require(protectionRoute().request))
        let (sandbox, coordinator) = try start(journal(version: 3, routes: [route()]), harness)
        #expect(harness.routes.rows.isEmpty)
        #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
        // The final clear leaves no engine record: the file is v2 again.
        #expect(try writtenVersion(sandbox) == 2)
        #expect(coordinator.currentHealth().mode == .active)
        #expect(harness.presence.observed == ["utun256"])
    }

    @Test("an ambiguous record with a route at its key is kept, and cleanup pending refuses engines and reactivation")
    func startupHoldsAmbiguousRoute() throws {
        let harness = EngineHarness()
        try harness.routes.add(try #require(protectionRoute().request))
        let (sandbox, coordinator) = try start(journal(version: 3, routes: [route(phase: "intent")]), harness)
        #expect(harness.routes.rows.count == 1)
        let engine = try #require(try journalSnapshot(sandbox).leases.first?.engine)
        #expect(engine.network?.protectionRoutes.map(\.phase) == [.intent])
        #expect(coordinator.currentHealth().mode == .quiescing)
        let other = try createLease(coordinator, profileB, operationID(2))
        #expect(coordinator.reserveEngine(intent(other)) == .leaseUnavailable)
        #expect(errorCode(send(coordinator, .lifecycleCancelUnregister, cancelPayload())) == .quiescing)
        // The lease cannot be removed while its engine record remains.
        #expect(try beginResult(coordinator).outcome == .partial)
    }

    @Test("an interface not proven absent keeps the record even with no routes", arguments: [
        InterfacePresence.present, .unknown(errno: EIO),
    ])
    func startupHoldsUnprovenInterface(presence: InterfacePresence) throws {
        let harness = EngineHarness()
        harness.presence.answer { _ in presence }
        let (sandbox, coordinator) = try start(journal(version: 3, routes: nil), harness)
        #expect(try journalSnapshot(sandbox).leases.first?.engine != nil)
        #expect(coordinator.currentHealth().mode == .quiescing)
    }

    @Test("a sweep that leaves survivors keeps the record and its routes in route-slice builds")
    func startupHoldsUnsweptIdentity() throws {
        let harness = EngineHarness()
        let request = try #require(protectionRoute().request)
        try harness.routes.add(request)
        harness.processes.setSurvivors([4_243], for: 34_000)
        harness.processes.stubbornSurvivors = true
        let (sandbox, coordinator) = try start(journal(version: 3, routes: [route()]), harness)
        #expect(harness.routes.rows.count == 1 && !harness.routes.operations.contains(.delete(request)))
        #expect(try journalSnapshot(sandbox).leases.first?.engine?.network?.protectionRoutes.count == 1)
        #expect(coordinator.currentHealth().mode == .quiescing)
    }

    @Test("a healthy engine holding protection routes does not block admission")
    func healthyEngineDoesNotBlock() throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        #expect(fixture.coordinator.reserveEngine(intent(first, unit: 256, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: first.leaseID, attemptID: attempt(1), routes: [protectionRoute()]))
        let second = try fixture.lease(profileB, 2)
        #expect(fixture.coordinator.reserveEngine(intent(second)) == .reserved)
        #expect(fixture.coordinator.currentHealth().mode == .active)
    }

    @Test("a lease whose engine record holds protection routes is never confirmed removed (the app's cleanup confirmation)")
    func removalRefusedWhileProtectionsHeld() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 256, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [protectionRoute()]))
        #expect(errorCode(send(fixture.coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .internalFailure)
        #expect(try fixture.journalEngine(lease)?.network?.protectionRoutes.count == 1)
    }

    @Test("a reservation re-checks cleanup pending under the lock after a passing lease check")
    func reservationRechecksPending() throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        let second = try fixture.lease(profileB, 2)
        #expect(fixture.coordinator.reserveEngine(intent(first, unit: 256, uid: 34_000)) == .reserved)
        let check = second.capabilityBytes.withUnsafeBytes {
            fixture.coordinator.checkLease(profileID: profileB, leaseID: second.leaseID, capability: $0)
        }
        #expect(check == .valid(acceptingStarts: true))
        fixture.coordinator.markCleanupPending(leaseID: first.leaseID, attemptID: attempt(1))
        #expect(fixture.coordinator.reserveEngine(intent(second)) == .leaseUnavailable)
        // Clearing the record ends the pending state.
        #expect(fixture.coordinator.clearEngine(leaseID: first.leaseID, attemptID: attempt(1), quarantining: nil))
        #expect(fixture.coordinator.reserveEngine(intent(second)) == .reserved)
    }

    @Test("live teardown closes the helper's own interface before checking that it is gone")
    func liveTeardownClosesDescriptorsFirst() async throws {
        let fixture = try EngineFixture()
        let interfaces = fixture.harness.interfaces
        fixture.harness.presence.answer { _ in interfaces.openedInterfaces.allSatisfy(\.isClosed) ? .absent : .present }
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(try journalSnapshot(fixture.sandbox).leases.first?.engine == nil)
        #expect(fixture.coordinator.currentHealth().mode == .active)
    }

    @Test("live teardown with the interface still present keeps the record and marks cleanup pending")
    func liveTeardownHoldsPresentInterface() async throws {
        let fixture = try EngineFixture()
        fixture.harness.presence.answer { _ in .present }
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(try journalSnapshot(fixture.sandbox).leases.first?.engine != nil)
        #expect(fixture.coordinator.currentHealth().mode == .quiescing)
    }
    @Test("a child that cannot be reaped keeps the record, and admission is blocked while teardown runs")
    func unreapedChildHolds() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.obeysStop = false
        fixture.harness.processes.ignoresKill = true
        // A protocol violation ends the event stream while the child lives on.
        runner.pushViolation()
        // Blocked in the reap wait: pending from the start of teardown.
        #expect(await eventually { fixture.coordinator.currentHealth().mode == .quiescing })
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(try journalSnapshot(fixture.sandbox).leases.first?.engine != nil)
        #expect(fixture.coordinator.currentHealth().mode == .quiescing)
    }

    @Test("a final clear that does not commit keeps the record and cleanup pending")
    func finalClearFailureHolds() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.sandbox.fileSystem.inject(.rename, times: 1)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(try journalSnapshot(fixture.sandbox).leases.first?.engine != nil)
        // The engine record stays, so the file stays v5 for an older helper to refuse.
        #expect(try writtenVersion(fixture.sandbox) == 5)
        #expect(fixture.coordinator.currentHealth().mode == .quiescing)
        let other = try fixture.lease(profileB, 2)
        #expect(fixture.coordinator.reserveEngine(intent(other)) == .leaseUnavailable)
    }

    @Test("re-reserving an attempt never erases its network state; an empty retry still succeeds")
    func reReservationKeepsNetwork() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 256, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 257, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [protectionRoute()]))
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 258, uid: 34_000)) == .leaseUnavailable)
        #expect(fixture.coordinator.protectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1)) == [protectionRoute()])
    }

    @Test("a protection key held by another engine is refused, never written into a journal the decoder would refuse")
    func updateRefusesKeyHeldElsewhere() throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        let second = try fixture.lease(profileB, 2)
        #expect(fixture.coordinator.reserveEngine(intent(first, unit: 256, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.reserveEngine(intent(second)) == .reserved)
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: first.leaseID, attemptID: attempt(1), routes: [protectionRoute()]))
        #expect(!fixture.coordinator.updateProtectionRoutes(leaseID: second.leaseID, attemptID: attempt(1), routes: [protectionRoute()]))
        #expect(try fixture.journalEngine(second)?.network == nil)
        #expect(try writtenVersion(fixture.sandbox) == 5)
    }

    @Test("a replacement list with a duplicate key is refused; the record and the journal on disk stay unchanged")
    func updateRefusesDuplicateList() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 256, uid: 34_000)) == .reserved)
        let other = protectionRoute("198.51.100.7/32")
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [other]))
        let before = try Data(contentsOf: URL(fileURLWithPath: fixture.sandbox.journalPath))
        #expect(!fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1),
                                                             routes: [protectionRoute(), protectionRoute()]))
        #expect(fixture.coordinator.protectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1)) == [other])
        #expect(try Data(contentsOf: URL(fileURLWithPath: fixture.sandbox.journalPath)) == before)
        #expect(try fixture.journalEngine(lease)?.network?.protectionRoutes == [other])
    }

    @Test("the ledger transfers one protection route between engines in one journal write")
    func ledgerTransfersRoute() throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        let second = try fixture.lease(profileB, 2)
        #expect(fixture.coordinator.reserveEngine(intent(first, unit: 256, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.reserveEngine(intent(second)) == .reserved)
        let other = protectionRoute("198.51.100.7/32")
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: first.leaseID, attemptID: attempt(1), routes: [protectionRoute(), other]))
        let key = protectionRoute().key
        // A mismatched attempt, a missing key or an uncommitted write keep the previous state.
        #expect(!fixture.coordinator.transferProtectionRoute(key: key, from: first.leaseID, attempt: attempt(2),
                                                             to: second.leaseID, attempt: attempt(1)))
        #expect(!fixture.coordinator.transferProtectionRoute(key: "192.0.2.99/32|4", from: first.leaseID, attempt: attempt(1),
                                                             to: second.leaseID, attempt: attempt(1)))
        fixture.sandbox.fileSystem.inject(.rename, times: 1)
        #expect(!fixture.coordinator.transferProtectionRoute(key: key, from: first.leaseID, attempt: attempt(1),
                                                             to: second.leaseID, attempt: attempt(1)))
        #expect(fixture.coordinator.protectionRoutes(leaseID: first.leaseID, attemptID: attempt(1)) == [protectionRoute(), other])
        #expect(try fixture.journalEngine(first)?.network?.protectionRoutes == [protectionRoute(), other])
        #expect(fixture.coordinator.transferProtectionRoute(key: key, from: first.leaseID, attempt: attempt(1),
                                                            to: second.leaseID, attempt: attempt(1)))
        #expect(fixture.coordinator.protectionRoutes(leaseID: first.leaseID, attemptID: attempt(1)) == [other])
        #expect(fixture.coordinator.protectionRoutes(leaseID: second.leaseID, attemptID: attempt(1)) == [protectionRoute()])
        #expect(try fixture.journalEngine(first)?.network?.protectionRoutes == [other])
        #expect(try fixture.journalEngine(second)?.network?.protectionRoutes == [protectionRoute()])
        #expect(try writtenVersion(fixture.sandbox) == 5)
    }

    @Test("an unregister that begins after a passing lease check still refuses the reservation")
    func reservationRechecksMode() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let check = lease.capabilityBytes.withUnsafeBytes {
            fixture.coordinator.checkLease(profileID: profileA, leaseID: lease.leaseID, capability: $0)
        }
        #expect(check == .valid(acceptingStarts: true))
        // Unregister quiesces in memory; a failed persist cleans nothing, so
        // the lease stays active while the mode is quiescing.
        fixture.sandbox.fileSystem.inject(.rename, times: 1)
        #expect(errorCode(send(fixture.coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)
        #expect(try queryState(fixture.coordinator, profileA, lease) == .active)
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 256, uid: 34_000)) == .leaseUnavailable)
    }
    #else
    @Test("other builds keep a v3 or v5 journal's bytes, still sweep the reserved range, and touch no route", arguments: [3, 5])
    func flagOffPreservesVersionThree(version: Int) throws {
        let harness = EngineHarness()
        let text = journal(version: version, routes: [route()])
        let (sandbox, coordinator) = try start(text, harness)
        #expect(try sandbox.journalBytes() == Data(text.utf8))
        #expect(harness.routes.operations.isEmpty && harness.presence.observed.isEmpty)
        #expect(coordinator.currentHealth().mode == .quiescing)
        // Unregister refuses to report completion and rewrites nothing.
        _ = send(coordinator, .lifecycleBeginUnregister, beginPayload())
        #expect(try sandbox.journalBytes() == Data(text.utf8))
    }

    @Test("other builds keep today's teardown: a present interface does not hold a v2 record")
    func flagOffKeepsDefaultTeardown() throws {
        let harness = EngineHarness()
        harness.presence.answer { _ in .present }
        let (sandbox, coordinator) = try start(journal(version: 2, routes: nil), harness)
        #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
        #expect(harness.presence.observed.isEmpty && harness.routes.operations.isEmpty)
        #expect(coordinator.currentHealth().mode == .active)
    }
    #endif
}

#if ZEOVPN_ROUTE_SLICE
/// The first lease's engine network as persisted.
private func storedNetwork(_ sandbox: LeaseStoreSandbox) throws -> LeaseJournalSnapshot.Network? {
    try LeaseJournalCodec.decode(Data(contentsOf: URL(fileURLWithPath: sandbox.journalPath))).leases.first?.engine?.network
}

/// M3 D1: DNS cleanup records survive protection-route updates. Replacing
/// the protection list, even with an empty one, keeps the resolver and guard
/// records, the journal stays v6 on disk, and the engine cannot be cleared
/// until those records are cleared.
@Suite("Route slice: DNS records survive protection-route updates")
struct RouteSliceDNSRecordTests {
    @Test("a route update keeps resolver and guard records; v6 stays until they are cleared, and only then may the engine clear")
    func routeUpdatesKeepDNSRecords() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let attemptID = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000001")!
        let intent = EngineIntent(leaseID: lease.leaseID, attemptID: attemptID, interfaceUnit: 256, uid: 34_000, gid: 34_000)
        #expect(fixture.coordinator.reserveEngine(intent) == .reserved)
        let resolver = LeaseJournalSnapshot.Resolver(token: String(repeating: "a1", count: 16), digest: String(repeating: "0f", count: 32),
                                                     phase: .published)
        let guardRecord = LeaseJournalSnapshot.Guard(prefix: "192.0.2.52/31", loopbackIndex: 1, phase: .applied)
        let protection = LeaseJournalSnapshot.ProtectionRoute(destination: "203.0.113.9/32", gatewayKind: .address, gateway: "192.0.2.1",
                                                              gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 4, scoped: true,
                                                              phase: .applied)
        #expect(fixture.coordinator.updateDNSRecords(leaseID: lease.leaseID, attemptID: attemptID, resolvers: [resolver], guards: [guardRecord]))
        #expect(try writtenVersion(fixture.sandbox) == 6)
        for routes in [[protection], []] {
            #expect(fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attemptID, routes: routes))
            #expect(try writtenVersion(fixture.sandbox) == 6)
            let network = try storedNetwork(fixture.sandbox)
            #expect(network?.resolvers == [resolver] && network?.guards == [guardRecord] && network?.protectionRoutes == routes)
            #expect(!fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attemptID, quarantining: nil))
        }
        // A stale attempt cannot touch the records.
        #expect(!fixture.coordinator.updateDNSRecords(leaseID: lease.leaseID, attemptID: AttemptID(rawValue: "0000feed-0000-4000-8000-000000000002")!,
                                                     resolvers: nil, guards: nil))
        #expect(fixture.coordinator.updateDNSRecords(leaseID: lease.leaseID, attemptID: attemptID, resolvers: nil, guards: [guardRecord]))
        #expect(try writtenVersion(fixture.sandbox) == 6)
        #expect(!fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attemptID, quarantining: nil))
        #expect(fixture.coordinator.updateDNSRecords(leaseID: lease.leaseID, attemptID: attemptID, resolvers: nil, guards: nil))
        #expect(try writtenVersion(fixture.sandbox) == 5)
        #expect(try storedNetwork(fixture.sandbox) == nil)
        #expect(fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attemptID, quarantining: nil))
        #expect(try writtenVersion(fixture.sandbox) == 2)
    }

    @Test("invalid DNS records are refused without changing state")
    func invalidRecordsRefused() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let attemptID = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000001")!
        let intent = EngineIntent(leaseID: lease.leaseID, attemptID: attemptID, interfaceUnit: 256, uid: 34_000, gid: 34_000)
        #expect(fixture.coordinator.reserveEngine(intent) == .reserved)
        let bad = LeaseJournalSnapshot.Guard(prefix: "192.0.2.53/31", loopbackIndex: 1, phase: .applied)
        #expect(!fixture.coordinator.updateDNSRecords(leaseID: lease.leaseID, attemptID: attemptID, resolvers: nil, guards: [bad]))
        let two = ["a1", "b2"].map {
            LeaseJournalSnapshot.Resolver(token: String(repeating: $0, count: 16), digest: String(repeating: "0f", count: 32), phase: .intent)
        }
        #expect(!fixture.coordinator.updateDNSRecords(leaseID: lease.leaseID, attemptID: attemptID, resolvers: two, guards: nil))
        #expect(try storedNetwork(fixture.sandbox) == nil)
        #expect(fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attemptID, quarantining: nil))
    }
}
#endif
