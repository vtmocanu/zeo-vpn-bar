import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime

/// A value shared with a scan hook.
private final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func get() -> Value { lock.withLock { value } }
    func set(_ new: Value) { lock.withLock { value = new } }
    @discardableResult
    func mutate<R>(_ body: (inout Value) -> R) -> R { lock.withLock { body(&value) } }
}

/// PRD #20 M2: a guarded quit holds the admission gate while it reads the
/// runtimes, accepts only one named attempt waiting for an engine challenge
/// as the app's only activity, and once the app is quitting no admission
/// ever reopens.
@Suite("Guarded quit and the sticky quitting gate", .timeLimit(.minutes(1)))
struct GuardedQuitGateTests {
    /// A coordinator over `h`'s stores whose scan awaits `hook` before each
    /// per-profile query.
    static func coordinator(
        _ h: RuntimeHarness, hook: (@Sendable (ProfileID) async -> Void)? = nil
    ) -> RuntimeCoordinator {
        RuntimeCoordinator(
            dependencies: RuntimeDependencies(
                profileStore: h.profileStore,
                credentialStore: h.credentialStore,
                helper: h.helper,
                clock: ContinuousClock(),
                timeouts: .default,
                observer: nil,
                beforeRemovalScanQuery: hook
            ),
            adapters: EngineAdapterRegistry(adapters: [h.adapter])
        )
    }

    /// Connects `id` and drives it to an engine challenge.
    static func challenged(_ h: RuntimeHarness, _ coordinator: RuntimeCoordinator, _ id: ProfileID) async throws -> AttemptID {
        let attempt = try await coordinator.connect(profileID: id)
        let session = try #require(h.adapter.session(for: attempt))
        session.configureChallenges(delivery: .accepted)
        session.emit(.authenticationChallenge(GatewayAuthFormFixture.challenge))
        let waiting = ProfileRuntimeState.waitingForAuthentication(attempt, .engineChallenge(GatewayAuthFormFixture.challenge))
        try #require(await eventually { await coordinator.state(of: id) == waiting })
        return attempt
    }

    /// Gives `id` an idle runtime, so the scan has it to read.
    static func touch(_ coordinator: RuntimeCoordinator, _ id: ProfileID) async throws {
        _ = try await coordinator.connect(profileID: id)
        await coordinator.disconnect(profileID: id)
        // Cancelled while connecting: it ends failed (cancelled), which
        // still counts as idle.
        switch await coordinator.state(of: id) {
        case .disconnected, .failed: break
        case let state: Issue.record("not idle: \(state)")
        }
    }

    static func profiles(_ count: Int) throws -> [VPNProfile] {
        try (0..<count).map { try RuntimeFixtures.profile(ProfileID(), name: "Profile \($0)") }
    }

    static func ready(_ scan: GuardedQuitScan) -> GuardedQuitHold? {
        if case .ready(let hold) = scan { hold } else { nil }
    }

    @Test("the one attempt waiting for an engine challenge is ready; accepting refuses every connect for good")
    func acceptedQuitIsSticky() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)

        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[1].id) }
        #expect(await c.commitGuardedQuit(hold) == .accepted)
        // Releasing the hold after acceptance never reopens admission.
        c.endGuardedQuit(hold)
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[1].id) }
        #expect(await c.beginHelperRemoval() == nil)
        #expect(await c.beginGuardedQuit(expected: attempt) == .busy)
        await c.disconnect(profileID: ps[0].id)
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[0].id) }
    }

    @Test("a matching token at a credential prompt is refused, and admission reopens")
    func credentialPromptRefused() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [login])
        let attempt = try await h.coordinator.connect(profileID: ps[0].id)
        try #require(await h.awaitState(ps[0].id) {
            if case .waitingForAuthentication(attempt, .credentials) = $0 { true } else { false }
        })
        #expect(await h.coordinator.beginGuardedQuit(expected: attempt) == .staleAttempt)
        try await h.saveCredential(RuntimeFixtures.secretB, profileID: ps[1].id, slot: login)
        let other = try await h.coordinator.connect(profileID: ps[1].id)
        #expect(await h.coordinator.state(of: ps[1].id).attemptID == other)
        await h.coordinator.disconnect(profileID: ps[1].id)
        await h.coordinator.disconnect(profileID: ps[0].id)
    }

    @Test("a token that is not the waiting attempt is refused, and admission reopens")
    func wrongTokenRefused() async throws {
        let ps = try Self.profiles(1)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        _ = try await Self.challenged(h, c, ps[0].id)
        #expect(await c.beginGuardedQuit(expected: AttemptID()) == .staleAttempt)
        await c.disconnect(profileID: ps[0].id)
        _ = try await c.connect(profileID: ps[0].id)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("with no attempt anywhere the quit is refused")
    func noAttemptRefused() async throws {
        let ps = try Self.profiles(1)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        try await Self.touch(c, ps[0].id)
        #expect(await c.beginGuardedQuit(expected: AttemptID()) == .staleAttempt)
    }

    @Test("another profile with an attempt refuses the quit, whatever its phase")
    func otherAttemptRefused() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        _ = try await c.connect(profileID: ps[1].id)
        #expect(await c.beginGuardedQuit(expected: attempt) == .staleAttempt)
        // The same refusal once that attempt is connected.
        let other = try #require(await c.state(of: ps[1].id).attemptID)
        let session = try #require(h.adapter.session(for: other))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await eventually { if case .connected = await c.state(of: ps[1].id) { true } else { false } })
        #expect(await c.beginGuardedQuit(expected: attempt) == .staleAttempt)
        await c.disconnect(profileID: ps[1].id)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("a profile whose deletion is under way refuses the quit; once the deletion ends, the quit is ready")
    func deletionRefused() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        // A stray lease intent gives the deletion a helper recover step,
        // which the gated reply holds open with no attempt on the profile.
        try await h.profileStore.recordLeaseIntent(
            profileID: ps[1].id, operation: try #require(OperationReference(rawValue: OperationID().rawValue))
        )
        let recover = AsyncGate()
        h.helper.scriptRecover(.gated(recover, then: .removed))
        let deletion = Task { try await c.deleteProfile(id: ps[1].id) }
        #expect(await eventually { recover.arrivedCount > 0 })
        #expect(await c.state(of: ps[1].id).attemptID == nil, "the deleted profile has no attempt; only the deletion refuses")
        #expect(await c.beginGuardedQuit(expected: attempt) == .staleAttempt)
        recover.open()
        try await deletion.value
        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        c.endGuardedQuit(hold)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("the commit checks again: an attempt that moved on after the scan is stale, and admission reopens", arguments: [
        "authenticated", "exited",
    ])
    func commitRechecksTheAttempt(_ move: String) async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(move == "exited" ? .exited(status: 1) : .authenticated)
        #expect(await eventually {
            if case .waitingForAuthentication = await c.state(of: ps[0].id) { false } else { true }
        })
        #expect(await c.commitGuardedQuit(hold) == .staleAttempt)
        _ = try await c.connect(profileID: ps[1].id)
        await c.disconnect(profileID: ps[1].id)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("the commit checks the other profiles again: a deletion started after the scan makes it stale")
    func commitRechecksOthers() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        try await h.profileStore.recordLeaseIntent(
            profileID: ps[1].id, operation: try #require(OperationReference(rawValue: OperationID().rawValue))
        )
        let recover = AsyncGate()
        h.helper.scriptRecover(.gated(recover, then: .removed))
        let deletion = Task { try await c.deleteProfile(id: ps[1].id) }
        #expect(await eventually { recover.arrivedCount > 0 })
        #expect(await c.commitGuardedQuit(hold) == .staleAttempt)
        recover.open()
        try await deletion.value
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("a caller that stopped waiting before the commit's mark gets no quit: withdrawn, and admission reopens")
    func commitWithdrawn() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        #expect(await c.commitGuardedQuit(hold, stillWanted: { false }) == .withdrawn)
        _ = try await c.connect(profileID: ps[1].id)
        #expect(await c.state(of: ps[1].id).attemptID != nil, "admission reopened")
        await c.disconnect(profileID: ps[1].id)
        // The released hold can no longer accept, and a new check still can.
        #expect(await c.commitGuardedQuit(hold) == .busy)
        let again = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        #expect(await c.commitGuardedQuit(again) == .accepted)
        c.endGuardedQuit(again)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("a plain quit between the scan and the commit makes the commit busy, and admission stays closed")
    func commitAfterPlainQuit() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        c.markQuitting()
        #expect(await c.commitGuardedQuit(hold) == .busy)
        c.endGuardedQuit(hold)
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[1].id) }
    }

    @Test("a removal holding the gate makes the quit busy and keeps its own hold")
    func removalBusy() async throws {
        let ps = try Self.profiles(1)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        let removal = try #require(await c.beginHelperRemoval())
        #expect(await c.beginGuardedQuit(expected: attempt) == .busy)
        await c.disconnect(profileID: ps[0].id)
        await #expect(throws: RuntimeError.helperRemovalInProgress) { try await c.connect(profileID: ps[0].id) }
        await c.endHelperRemoval(removal.token)
        _ = try await c.connect(profileID: ps[0].id)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("while the scan holds the gate, connects are refused as quitting and a removal cannot begin")
    func scanHoldsTheGate() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let parked = AsyncGate()
        let parking = Locked(false)
        let c = Self.coordinator(h) { _ in if parking.get() { await parked.wait() } }
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        parking.set(true)
        let scan = Task { await c.beginGuardedQuit(expected: attempt) }
        #expect(await eventually { parked.arrivedCount > 0 })
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[1].id) }
        #expect(await c.beginHelperRemoval() == nil)
        #expect(await c.beginGuardedQuit(expected: attempt) == .busy)
        parking.set(false)
        parked.open()
        let hold = try #require(Self.ready(await scan.value))
        // Released without quitting: admission reopens, and the released
        // hold can no longer accept.
        c.endGuardedQuit(hold)
        #expect(await c.commitGuardedQuit(hold) == .busy)
        _ = try await c.connect(profileID: ps[1].id)
        await c.disconnect(profileID: ps[1].id)
        await c.disconnect(profileID: ps[0].id)
    }

    @Test("a plain quit during the scan: releasing the scan's hold never reopens admission")
    func plainQuitDuringScan() async throws {
        let ps = try Self.profiles(2)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let parked = AsyncGate()
        let parking = Locked(false)
        let c = Self.coordinator(h) { _ in if parking.get() { await parked.wait() } }
        try await Self.touch(c, ps[1].id)
        let attempt = try await Self.challenged(h, c, ps[0].id)
        parking.set(true)
        let scan = Task { await c.beginGuardedQuit(expected: attempt) }
        #expect(await eventually { parked.arrivedCount > 0 })
        c.markQuitting()
        parking.set(false)
        parked.open()
        let hold = try #require(Self.ready(await scan.value))
        c.endGuardedQuit(hold)
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[1].id) }
        #expect(await c.beginHelperRemoval() == nil)
    }

    @Test("a plain quit refuses every later connect and removal", arguments: [false, true])
    func plainQuitIsSticky(_ duringRemoval: Bool) async throws {
        let ps = try Self.profiles(1)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let c = Self.coordinator(h)
        let removal = duringRemoval ? await c.beginHelperRemoval() : nil
        c.markQuitting()
        if let removal { await c.endHelperRemoval(removal.token) }
        await #expect(throws: RuntimeError.appQuitting) { try await c.connect(profileID: ps[0].id) }
        #expect(await c.beginHelperRemoval() == nil)
        #expect(await c.beginGuardedQuit(expected: AttemptID()) == .busy)
    }

    @Test("the matched attempt is read again last: one that moved on during the scan is refused")
    func matchReadAgain() async throws {
        // The scan's order is the runtimes' dictionary order; retry until
        // the target is read before the last query, which then parks.
        var exercised = 0
        for _ in 0..<20 where exercised < 3 {
            if try await Self.moveDuringScan() { exercised += 1 }
        }
        #expect(exercised == 3)
    }

    @Test("the commit's final check runs in the attempt's own runtime: a move after the commit's rescan read it is stale, and admission reopens")
    func commitFinalCheck() async throws {
        var exercised = 0
        for _ in 0..<20 where exercised < 3 {
            if try await Self.moveDuringCommit() { exercised += 1 }
        }
        #expect(exercised == 3)
    }

    /// True when the commit's rescan read the target before its last query,
    /// which parks while the target moves on; the commit must then refuse.
    static func moveDuringCommit() async throws -> Bool {
        let ps = try Self.profiles(5)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let parked = AsyncGate()
        let queried = Locked<[ProfileID]>([])
        let parking = Locked(false)
        let target = ps[0].id
        let c = Self.coordinator(h) { id in
            guard parking.get() else { return }
            let count = queried.mutate { $0.append(id); return $0.count }
            if count == ps.count, id != target { await parked.wait() }
        }
        for p in ps.dropFirst() { try await Self.touch(c, p.id) }
        let attempt = try await Self.challenged(h, c, target)
        let hold = try #require(Self.ready(await c.beginGuardedQuit(expected: attempt)))
        parking.set(true)
        let commit = Task { await c.commitGuardedQuit(hold) }
        #expect(await eventually { parked.arrivedCount > 0 || queried.get().count == ps.count })
        guard parked.arrivedCount > 0 else {
            if await commit.value == .accepted { return false }
            await c.disconnect(profileID: target)
            return false
        }
        try #require(h.adapter.session(for: attempt)).emit(.authenticated)
        #expect(await eventually {
            if case .waitingForAuthentication = await c.state(of: target) { false } else { true }
        })
        parked.open()
        #expect(await commit.value == .staleAttempt)
        // A stale commit in the attempt's runtime releases the hold: admission reopens.
        let other = ps[1].id
        _ = try await c.connect(profileID: other)
        #expect(await c.state(of: other).attemptID != nil, "admission reopened after the stale commit")
        await c.disconnect(profileID: other)
        await c.disconnect(profileID: target)
        return true
    }

    /// True when the target was read first and moved on while the scan was
    /// parked on a later profile; the scan must then refuse.
    static func moveDuringScan() async throws -> Bool {
        let ps = try Self.profiles(5)
        let h = try await RuntimeHarness.make(profiles: ps, slots: [])
        let parked = AsyncGate()
        let queried = Locked<[ProfileID]>([])
        let parking = Locked(false)
        let target = ps[0].id
        let c = Self.coordinator(h) { id in
            guard parking.get() else { return }
            let count = queried.mutate { $0.append(id); return $0.count }
            if count == ps.count, id != target { await parked.wait() }
        }
        for p in ps.dropFirst() { try await Self.touch(c, p.id) }
        let attempt = try await Self.challenged(h, c, target)
        parking.set(true)
        let scan = Task { await c.beginGuardedQuit(expected: attempt) }
        #expect(await eventually { parked.arrivedCount > 0 || queried.get().count == ps.count })
        guard parked.arrivedCount > 0 else {
            if let hold = Self.ready(await scan.value) { c.endGuardedQuit(hold) }
            await c.disconnect(profileID: target)
            return false
        }
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(.authenticated)
        #expect(await eventually {
            if case .waitingForAuthentication = await c.state(of: target) { false } else { true }
        })
        parked.open()
        #expect(await scan.value == .staleAttempt)
        await c.disconnect(profileID: target)
        return true
    }
}
