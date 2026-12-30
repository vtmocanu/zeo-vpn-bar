import Darwin
import PrivilegedIPC
import Testing
@testable import ZeoVPNHelperCore

/// Which builds can change this Mac's routes and DNS at all.
struct ProductionNetworkAccessTests {
    #if ZEOVPN_ROUTE_SLICE
    @Test("a route-slice helper has the real route table")
    func routeSliceBuild() {
        #expect(EngineEnvironment.production(runnerSource: "/nonexistent").routes is POSIXRouteTable)
    }
    #else
    @Test("a normal build's helper has nothing that changes routes or DNS, and never agrees to do it")
    func normalBuild() {
        let environment = EngineEnvironment.production(runnerSource: "/nonexistent")
        #expect(environment.routes is UnavailableRouteTable)
        #expect(environment.guardTable is UnavailableGuardTable)
        #expect(environment.networkSnapshot is UnknownNetworkSnapshotReader)
        let session = environment.resolverStore()
        defer { session.close() }
        #expect(session is UnavailableResolverStoreSession)
        // The app cannot ask for it, and no record of it can be read or written.
        #expect(PrivilegedIPCWireContract.supportedProtocolVersions == [1, 2])
        #expect(LeaseJournalFormat.production == .normal)
    }

    @Test("a normal build connects, disconnects and recovers without once asking the route table")
    func routeTableIsNeverAsked() async throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1), second = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(first, profileA, attempt(1))
        _ = try await fixture.startUp(second, profileB, attempt(2), address: "198.51.100.11")
        // One beside the other.
        _ = fixture.stop(first, profileA, attempt(1))
        #expect(await eventually { (try? fixture.journalEngine(first)) == .some(nil) })
        #expect(try fixture.journalEngine(second) != nil)
        #expect(fixture.harness.routes.operations.isEmpty)

        // The next helper clears what this one left in the journal.
        let next = EngineHarness()
        let coordinator = LeaseCoordinator(
            root: fixture.sandbox.root, expectedOwnerUID: getuid(), random: fixture.sandbox.random,
            fileSystem: fixture.sandbox.fileSystem, engineEnvironment: next.environment()
        )
        #expect(await eventually { (try? fixture.journalEngine(second)) == .some(nil) })
        #expect(next.routes.operations.isEmpty)
        withExtendedLifetime(coordinator) {}
    }
    #endif
}
