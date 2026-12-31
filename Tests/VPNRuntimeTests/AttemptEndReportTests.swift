import Foundation
import PrivilegedIPC
@testable import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime

/// Fails the next write after its file was already renamed into place.
private final class RenamedWriteFault: @unchecked Sendable {
    private let lock = NSLock()
    private var armed = false

    func arm() { lock.withLock { armed = true } }

    func check() throws {
        let fail = lock.withLock {
            defer { armed = false }
            return armed
        }
        if fail { throw ProfileStoreError.ioFailure(code: -1) }
    }
}

/// PRD #47: every attempt ends with one report, and only a report that proves
/// the cleanup can lead to an automatic try.
@Suite("Attempt end report", .timeLimit(.minutes(1)))
struct AttemptEndReportTests {
    private static func harness() async throws -> (RuntimeHarness, ProfileID) {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
        return (try await RuntimeHarness.make(profiles: [a, b], slots: [login]), a.id)
    }

    /// The one report of the harness, once it arrived.
    private static func onlyEnd(_ h: RuntimeHarness) async throws -> StateRecorder.End {
        #expect(await eventually { !h.recorder.ends.isEmpty })
        await settle()
        #expect(h.recorder.ends.count == 1)
        return try #require(h.recorder.ends.first)
    }

    private static func decision(_ report: AttemptEndReport) -> ReconnectPolicy.Decision {
        ReconnectPolicy.decide(report: report, triesUsed: nil, limit: { _ in nil })
    }

    private static func operation() throws -> OperationReference {
        try #require(OperationReference(uuid: UUID()))
    }

    @Test("a dropped connection is reported once, after its final state, with the time it was up")
    func droppedConnection() async throws {
        let (h, a) = try await Self.harness()
        let stop = AsyncGate()
        h.adapter.gateStops(stop)
        let (attempt, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        h.clock.advance(by: .seconds(90))
        session.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { stop.arrivedCount == 1 })
        // Teardown time is not connection time.
        h.clock.advance(by: .seconds(5))
        #expect(h.recorder.ends.isEmpty)
        stop.open()

        let end = try await Self.onlyEnd(h)
        #expect(end == .init(
            profileID: a,
            report: AttemptEndReport(
                attemptID: attempt, cause: .gatewayUnreachable, connectedFor: .seconds(90), cleanup: .confirmed
            ),
            state: .failed(.gatewayUnreachable)
        ))
        #expect(Self.decision(end.report) == .retry(number: 1, delay: .seconds(2)))
    }

    @Test("owed cleanup outranks an eligible cause: the report follows cleanupPending and allows no try")
    func owedCleanup() async throws {
        let (h, a) = try await Self.harness()
        let (_, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        h.helper.scriptRemove(.failed(.unavailable))
        session.emit(.failed(.gatewayUnreachable))

        let end = try await Self.onlyEnd(h)
        guard case .cleanupPending? = end.state else {
            Issue.record("the report came before the final state")
            return
        }
        #expect(end.report.cleanup == .unconfirmed)
        #expect(Self.decision(end.report) == .stop(.cleanupUnconfirmed))

        // A later successful cleanup does not send a second report.
        try await h.coordinator.retryCleanup(profileID: a)
        await settle()
        #expect(h.recorder.ends.count == 1)
    }

    @Test("a user disconnect is reported without a cause")
    func userDisconnect() async throws {
        let (h, a) = try await Self.harness()
        let (attempt, _) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        await h.coordinator.disconnect(profileID: a)
        let end = try await Self.onlyEnd(h)
        #expect(end.report == AttemptEndReport(
            attemptID: attempt, cause: nil, connectedFor: .zero, cleanup: .confirmed
        ))
        #expect(Self.decision(end.report) == .none)
    }

    @Test("an engine that did not stop in time leaves the cleanup unconfirmed")
    func stopTimedOut() async throws {
        let (h, a) = try await Self.harness()
        let stop = AsyncGate()
        defer { stop.open() }
        h.adapter.gateStops(stop)
        let (_, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        session.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { stop.arrivedCount == 1 && h.clock.pendingSleepers == 1 })
        h.clock.advance(by: RuntimeTimeouts.default.disconnect)
        let end = try await Self.onlyEnd(h)
        #expect(end.state == .failed(.gatewayUnreachable))
        #expect(end.report.cleanup == .unconfirmed)
    }

    @Test("a create still unanswered leaves the cleanup unconfirmed although the ledger is empty")
    func createInFlight() async throws {
        let (h, a) = try await Self.harness()
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a, slot: login)
        let create = AsyncGate()
        h.helper.scriptCreate(.gated(create))
        let connecting = Task { try await h.coordinator.connect(profileID: a) }
        #expect(await eventually { create.arrivedCount == 1 && h.clock.pendingSleepers == 1 })
        h.clock.advance(by: RuntimeTimeouts.default.connect)

        let end = try await Self.onlyEnd(h)
        #expect(try await h.intents().isEmpty)
        #expect(end.report.cleanup == .unconfirmed)
        #expect(end.report.connectedFor == nil)
        create.open()
        _ = try await connecting.value
    }

    @Test("a lease record whose write failed after the rename leaves the cleanup unconfirmed")
    func intentWriteFailedAfterRename() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let fault = RenamedWriteFault()
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login]) { paths in
            ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
                if phase == .afterRename { try fault.check() }
            }))
        }
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
        fault.arm()
        try await h.coordinator.connect(profileID: a.id)
        let end = try await Self.onlyEnd(h)
        #expect(end.report.cause == .helperDenied(.leaseIntentNotRecorded))
        #expect(end.report.cleanup == .unconfirmed)
    }

    @Test("a refused create that is confirmed gone is confirmed, and never connected")
    func refusedCreate() async throws {
        let (h, a) = try await Self.harness()
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a, slot: login)
        h.helper.scriptCreate(.failed(.protocolError(.quiescing)))
        try await h.coordinator.connect(profileID: a)
        let end = try await Self.onlyEnd(h)
        #expect(end.report.cause == .helperDenied(.helper(.protocolError(.quiescing))))
        #expect(end.report.connectedFor == nil)
        #expect(end.report.cleanup == .confirmed)
    }

    @Test("a lease record left for this profile makes it unconfirmed, one of another profile does not",
          arguments: [true, false])
    func leftoverIntent(own: Bool) async throws {
        let (h, a) = try await Self.harness()
        let (_, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        try await h.profileStore.recordLeaseIntent(
            profileID: own ? a : RuntimeFixtures.idB, operation: try Self.operation()
        )
        session.emit(.failed(.gatewayUnreachable))
        let end = try await Self.onlyEnd(h)
        #expect(end.report.cleanup == (own ? .unconfirmed : .confirmed))
    }

    @Test("a ledger read that never returns holds back only the report: Disconnect and the final state do not wait",
          arguments: [true, false])
    func hungLedgerRead(dropsFirst: Bool) async throws {
        let (base, a) = try await Self.harness()
        // Held longer than any wait below, so a Disconnect that waits for it fails.
        let ledger = AsyncGate(bound: .seconds(50))
        defer { ledger.open() }
        let recorder = StateRecorder()
        let coordinator = RuntimeCoordinator(
            dependencies: RuntimeDependencies(
                profileStore: base.profileStore, credentialStore: base.credentialStore, helper: base.helper,
                clock: base.clock, timeouts: .default, observer: recorder.observer,
                attemptEndObserver: recorder.attemptEndObserver,
                beforeEndLedgerRead: { await ledger.wait() }
            ),
            adapters: EngineAdapterRegistry(adapters: [base.adapter])
        )
        let h = RuntimeHarness(
            base: base.base, paths: base.paths, profileStore: base.profileStore, backend: base.backend,
            credentialStore: base.credentialStore, helper: base.helper, adapter: base.adapter, clock: base.clock,
            recorder: recorder, coordinator: coordinator
        )
        let (_, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        let final: ProfileRuntimeState = dropsFirst ? .failed(.gatewayUnreachable) : .disconnected
        if dropsFirst {
            session.emit(.failed(.gatewayUnreachable))
            #expect(await h.awaitState(a) { $0 == final })
        }
        #expect(await Self.disconnects(h, a))
        #expect(await eventually { ledger.arrivedCount == 1 })
        #expect(recorder.states(for: a).last == final)
        // Without a report nothing can decide on a retry.
        await settle()
        #expect(recorder.ends.isEmpty)
        #expect(h.adapter.sessions.count == 1)

        // A new attempt is not held up either.
        let next = try await h.coordinator.connect(profileID: a)
        #expect(await h.coordinator.state(of: a).attemptID == next)
        #expect(await Self.disconnects(h, a))
        #expect(recorder.ends.isEmpty)
    }

    /// Whether Disconnect returns while the ledger read is still held. The wait
    /// is long because a busy full run can delay any task by many seconds.
    private static func disconnects(_ h: RuntimeHarness, _ profileID: ProfileID) async -> Bool {
        let returned = AsyncGate()
        defer { returned.open() }
        Task {
            await h.coordinator.disconnect(profileID: profileID)
            await returned.wait()
        }
        return await eventually { returned.arrivedCount == 1 }
    }

    // MARK: Withdrawn starts

    @Test("a withdrawn start creates no attempt and leaves the state and details as they were")
    func withdrawnStart() async throws {
        let (h, a) = try await Self.harness()
        let (_, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        session.emit(.failed(.gatewayUnreachable))
        _ = try await Self.onlyEnd(h)
        let states = h.recorder.all.count
        let details = await h.coordinator.connectionDetails(profileID: a)
        let calls = h.helper.calls.count

        await #expect(throws: RuntimeError.startWithdrawn) {
            try await h.coordinator.connect(profileID: a, stillWanted: { false })
        }
        await settle()
        #expect(h.recorder.all.count == states)
        #expect(await h.coordinator.connectionDetails(profileID: a) == details)
        #expect(h.helper.calls.count == calls)
        #expect(h.recorder.ends.count == 1)
        #expect(h.adapter.sessions.count == 1)
    }

    @Test("owed cleanup refuses an automatic start in the runtime and allows the user's")
    func owedCleanupRefusesAutomaticStart() async throws {
        let (h, a) = try await Self.harness()
        let (_, session) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        h.helper.scriptRemove(.failed(.unavailable))
        session.emit(.failed(.gatewayUnreachable))
        #expect(try await Self.onlyEnd(h).report.cleanup == .unconfirmed)
        let owed = await h.coordinator.state(of: a)
        guard case .cleanupPending = owed else {
            Issue.record("no cleanup is owed")
            return
        }
        await #expect(throws: RuntimeError.cleanupOwed) {
            try await h.coordinator.connect(profileID: a, refusingOwedCleanup: true)
        }
        #expect(await h.coordinator.state(of: a) == owed)
        #expect(h.adapter.sessions.count == 1)
        let attempt = try await h.coordinator.connect(profileID: a)
        #expect(await h.coordinator.state(of: a).attemptID == attempt)
        await h.coordinator.disconnect(profileID: a)
    }

    @Test("cleanup that becomes owed while an automatic start is on its way refuses it", .offCooperativePool)
    func cleanupOwedOnTheWay() async throws {
        let (h, a) = try await Self.harness()
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a, slot: login)
        let create = AsyncGate()
        defer { create.open() }
        h.helper.scriptCreate(.gated(create))
        h.helper.scriptRemove(.failed(.unavailable))
        let connecting = Task { try await h.coordinator.connect(profileID: a) }
        #expect(await eventually { create.arrivedCount == 1 && h.clock.pendingSleepers == 1 })
        h.clock.advance(by: RuntimeTimeouts.default.connect)
        _ = try await Self.onlyEnd(h)
        #expect(await h.coordinator.state(of: a) == .failed(.timedOut(.connecting)))

        // Held between its dispatch and its admission until the late lease
        // could not be removed.
        let recorder = h.recorder
        h.adapter.onReadiness {
            create.open()
            for _ in 0..<1_000 {
                if case .cleanupPending? = recorder.states(for: a).last { return }
                Thread.sleep(forTimeInterval: 0.005)
            }
        }
        await #expect(throws: RuntimeError.cleanupOwed) {
            try await h.coordinator.connect(profileID: a, refusingOwedCleanup: true)
        }
        h.adapter.onReadiness(nil)
        _ = try await connecting.value
        #expect(h.adapter.sessions.isEmpty)
    }

    @Test("a newer attempt refuses an automatic start whatever its permit says")
    func newerAttemptWins() async throws {
        let (h, a) = try await Self.harness()
        let (attempt, _) = try await h.connectToConnected(a, saved: RuntimeFixtures.secretA)
        await #expect(throws: RuntimeError.attemptInProgress) {
            try await h.coordinator.connect(profileID: a, stillWanted: { true })
        }
        #expect(await h.coordinator.state(of: a) == .connected(attempt))
    }
}
