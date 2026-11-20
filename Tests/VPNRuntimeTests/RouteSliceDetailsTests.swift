#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime

// Route slice S6b: the runtime keeps the live route report in the details and
// a bounded summary of the ended attempt, with cleanup confirmation.

private func report(installed: Int, retained: Int, failure: EngineNetworkReport.Failure? = nil) throws -> EngineNetworkReport {
    try EngineNetworkReport(installedRouteCount: installed, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: retained,
                            skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: failure)
}

private func createdOperations(_ calls: [ScriptedHelperLeaseService.Call]) -> [OperationID] {
    calls.compactMap { if case .create(_, let id) = $0 { id } else { nil } }
}

private final class DetailsLog: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [RuntimeConnectionDetails] = []
    func record(_ value: RuntimeConnectionDetails) { lock.withLock { values.append(value) } }
    var last: RuntimeConnectionDetails? { lock.withLock { values.last } }
}

@Suite("Route slice: runtime route details", .timeLimit(.minutes(1)))
struct RouteSliceDetailsTests {
    private func connected(_ h: RuntimeHarness, _ profile: VPNProfile) async throws -> (AttemptID, FakeEngineSession) {
        let attempt = try await h.coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        #expect(await eventually { await h.coordinator.state(of: profile.id) == .connected(attempt) })
        return (attempt, session)
    }

    @Test("the live report is in the details; the ended summary survives the attempt with cleanup confirmed")
    func liveThenEnded() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let (attempt, session) = try await connected(h, profile)
        let live = try report(installed: 2, retained: 1)
        session.emit(.networkReported(live))
        #expect(await eventually { await h.coordinator.connectionDetails(profileID: profile.id).network == live })
        let final = try report(installed: 2, retained: 0)
        session.setNetwork(EngineNetworkSnapshot(engineStartSent: true, report: final))
        await h.coordinator.disconnect(profileID: profile.id)
        let details = await h.coordinator.connectionDetails(profileID: profile.id)
        #expect(details.attemptID == nil && details.network == nil)
        #expect(details.endedNetwork == EndedNetworkSummary(attemptID: attempt, report: final, cleanupConfirmed: true))
        #expect(await h.coordinator.state(of: profile.id) == .disconnected)
    }

    @Test("a route failure ends the attempt with its own cause and keeps the facts")
    func failure() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let (attempt, session) = try await connected(h, profile)
        let final = try report(installed: 2, retained: 0, failure: .changed)
        session.setNetwork(EngineNetworkSnapshot(engineStartSent: true, report: final))
        session.emit(.failed(.networkApplyFailed))
        #expect(await eventually { await h.coordinator.state(of: profile.id) == .failed(.networkApplyFailed) })
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).endedNetwork?.report == final)
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).endedNetwork?.attemptID == attempt)
    }

    @Test("no observed report stays unknown; failed release leaves cleanup unconfirmed until an explicit retry confirms it")
    func unknownThenConfirmed() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        // The app reads details from the observer: an idle runtime is dropped
        // once its cleanup is confirmed, so the coordinator then has none.
        let log = DetailsLog()
        let coordinator = RuntimeCoordinator(profileStore: h.profileStore, credentialStore: h.credentialStore,
            helper: h.helper, adapters: EngineAdapterRegistry(adapters: [h.adapter]), clock: h.clock,
            detailsObserver: { _, details in log.record(details) })
        let attempt = try await coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        #expect(await eventually { await coordinator.state(of: profile.id) == .connected(attempt) })
        session.setNetwork(EngineNetworkSnapshot(engineStartSent: true, report: nil))
        h.helper.scriptRemove(.failed(.protocolError(.quiescing)))
        await coordinator.disconnect(profileID: profile.id)
        guard case .cleanupPending = await coordinator.state(of: profile.id) else { Issue.record("not pending"); return }
        #expect(log.last?.endedNetwork == EndedNetworkSummary(attemptID: attempt, report: nil, cleanupConfirmed: false))
        try await coordinator.retryCleanup(profileID: profile.id)
        #expect(await coordinator.state(of: profile.id) == .disconnected)
        #expect(log.last?.endedNetwork == EndedNetworkSummary(attemptID: attempt, report: nil, cleanupConfirmed: true))
    }

    @Test("the summary uses what the stop's status reads recorded, not the last live report")
    func stopSuppliesFinalFacts() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let (attempt, session) = try await connected(h, profile)
        session.setNetwork(EngineNetworkSnapshot(engineStartSent: true, report: try report(installed: 2, retained: 1)))
        let final = try report(installed: 2, retained: 0)
        session.setNetworkAfterStop(EngineNetworkSnapshot(engineStartSent: true, report: final))
        await h.coordinator.disconnect(profileID: profile.id)
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).endedNetwork
            == EndedNetworkSummary(attemptID: attempt, report: final, cleanupConfirmed: true))
    }

    @Test("a stop that never returns: teardown completes at the timeout with the snapshot it has, cleanup unconfirmed")
    func stopNeverReturns() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let gate = AsyncGate()
        h.adapter.gateStops(gate)
        let (attempt, session) = try await connected(h, profile)
        let live = try report(installed: 2, retained: 1)
        session.setNetwork(EngineNetworkSnapshot(engineStartSent: true, report: live))
        // The helper refuses removal while its engine still runs.
        h.helper.scriptRemove(.failed(.protocolError(.internalFailure)))
        let disconnecting = Task { await h.coordinator.disconnect(profileID: profile.id) }
        #expect(await eventually { gate.arrivedCount == 1 && h.clock.pendingSleepers == 1 })
        h.clock.advance(by: .seconds(15))
        await disconnecting.value
        guard case .cleanupPending = await h.coordinator.state(of: profile.id) else { Issue.record("not pending"); gate.open(); return }
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).endedNetwork
            == EndedNetworkSummary(attemptID: attempt, report: live, cleanupConfirmed: false))
        gate.open()
    }

    @Test("a busy refusal reaches the runtime as its own cause")
    func busyRefusal() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let attempt = try await h.coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(.failed(.routeSliceBusy))
        #expect(await eventually {
            await h.coordinator.state(of: profile.id) == .failed(.routeSliceBusy)
        })
    }

    @Test("an attempt that never sent an engine start leaves no summary")
    func noStart() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        _ = try await connected(h, profile)
        await h.coordinator.disconnect(profileID: profile.id)
        #expect(await h.coordinator.connectionDetails(profileID: profile.id) == .empty)
    }

    @Test("a cleanup retry completing after a new attempt began never touches the new attempt's details")
    func staleCompletion() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let (_, session) = try await connected(h, profile)
        session.setNetwork(EngineNetworkSnapshot(engineStartSent: true, report: try report(installed: 1, retained: 1)))
        h.helper.scriptRemove(.failed(.protocolError(.quiescing)))
        await h.coordinator.disconnect(profileID: profile.id)
        let old = try #require(createdOperations(h.helper.calls).first)
        let gate = AsyncGate()
        h.helper.scriptRecover(.gated(gate, then: .removed))
        let retry = Task { try await h.coordinator.retryCleanup(profileID: profile.id) }
        try #require(await eventually { h.helper.calls.contains(.recover(profile.id, old)) })
        let second = try await h.coordinator.connect(profileID: profile.id)
        gate.open()
        try await retry.value
        let details = await h.coordinator.connectionDetails(profileID: profile.id)
        #expect(details.attemptID == second && details.endedNetwork == nil)
        await h.coordinator.disconnect(profileID: profile.id)
        #expect(await h.coordinator.connectionDetails(profileID: profile.id).endedNetwork == nil)
    }
}
#endif
