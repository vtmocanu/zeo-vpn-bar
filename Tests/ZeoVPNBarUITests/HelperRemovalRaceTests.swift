import Foundation
import HelperClient
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// A removal source that records, on entry, whether any profile still had a
/// live attempt: removal must never reach the helper with one.
private final class AttemptSpyRemoval: HelperRemovalSource, @unchecked Sendable {
    private let lock = NSLock()
    private var coordinator: RuntimeCoordinator?
    private var profiles: [ProfileID] = []
    private var entries = 0
    private var entriesWithAttempt = 0

    func watch(_ coordinator: RuntimeCoordinator, profiles: [ProfileID]) {
        lock.withLock {
            self.coordinator = coordinator
            self.profiles = profiles
        }
    }

    var entered: Int { lock.withLock { entries } }
    var enteredWithAttempt: Int { lock.withLock { entriesWithAttempt } }

    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        let (coordinator, profiles) = lock.withLock { (self.coordinator, self.profiles) }
        // Give a connect that was already past its gate every chance to land.
        for _ in 0..<20 { await Task.yield() }
        var live = false
        if let coordinator {
            for id in profiles where await coordinator.state(of: id).attemptID != nil {
                live = true
            }
        }
        lock.withLock {
            entries += 1
            if live { entriesWithAttempt += 1 }
        }
        return .helperUnreachable(.unavailable)
    }

    func resume() async -> HelperResumeOutcome {
        .resumed
    }
}

@Suite("Helper removal race with Connect", .timeLimit(.minutes(1)))
@MainActor
struct HelperRemovalRaceTests {
    @Test("a Connect racing Remove never leaves a live attempt when removal reaches the helper")
    func connectRacingRemove() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        var entered = 0
        var enteredWithAttempt = 0
        for _ in 0..<40 {
            let harness = try await UIHarness.make(profiles: [profile], start: false)
            for slot in FakeEngineAdapter.allSlots {
                try await harness.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
            }
            let spy = AttemptSpyRemoval()
            var dependencies = harness.model.dependencies
            dependencies.helperRemoval = spy
            let model = AppModel(dependencies: dependencies)
            await model.start()
            spy.watch(model.coordinator, profiles: [profile.id])
            #expect(model.connectControl(for: profile) == .connect)

            let connect = Task { await model.connect(profile.id) }
            let remove = Task { await model.performHelperAction(.removeHelper) }
            await connect.value
            await remove.value
            entered += spy.entered
            enteredWithAttempt += spy.enteredWithAttempt
            await model.disconnect(profile.id)
        }
        // Every iteration either refused the removal or kept the connect out.
        #expect(enteredWithAttempt == 0, "entered \(entered), with a live attempt \(enteredWithAttempt)")
    }
}

/// A removal source for two back-to-back removals: the first returns at once;
/// the second, inside its critical section, lets the first finish, then tries
/// a connect straight at the runtime and records whether it got through.
private final class OverlapSpyRemoval: HelperRemovalSource, @unchecked Sendable {
    private let lock = NSLock()
    private var coordinator: RuntimeCoordinator?
    private var profile: ProfileID?
    private var calls = 0
    private var connectsInside = 0

    func watch(_ coordinator: RuntimeCoordinator, profile: ProfileID) {
        lock.withLock {
            self.coordinator = coordinator
            self.profile = profile
        }
    }

    var entered: Int { lock.withLock { calls } }
    var connectInsideSecondRemoval: Int { lock.withLock { connectsInside } }

    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        let (call, coordinator, profile) = lock.withLock { () -> (Int, RuntimeCoordinator?, ProfileID?) in
            calls += 1
            return (calls, self.coordinator, self.profile)
        }
        guard call >= 2, let coordinator, let profile else { return .helperUnreachable(.unavailable) }
        // Let the first removal run to its end.
        for _ in 0..<50 { await Task.yield() }
        if (try? await coordinator.connect(profileID: profile)) != nil {
            lock.withLock { connectsInside += 1 }
            await coordinator.disconnect(profileID: profile)
        }
        return .helperUnreachable(.unavailable)
    }

    func resume() async -> HelperResumeOutcome {
        .resumed
    }
}

@Suite("Helper removal overlap", .timeLimit(.minutes(1)))
@MainActor
struct HelperRemovalOverlapTests {
    @Test("one removal's end never reopens the runtime gate inside the next removal")
    func overlappingRemovals() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        var overlaps = 0
        var connectInside = 0
        for iteration in 0..<20 {
            let harness = try await UIHarness.make(profiles: [profile], start: false)
            for slot in FakeEngineAdapter.allSlots {
                try await harness.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
            }
            let spy = OverlapSpyRemoval()
            var dependencies = harness.model.dependencies
            dependencies.helperRemoval = spy
            let model = AppModel(dependencies: dependencies)
            await model.start()
            spy.watch(model.coordinator, profile: profile.id)

            let first = Task { await model.performHelperAction(.removeHelper) }
            // Press Remove again as soon as the first removal's status allows it.
            let second = Task {
                for _ in 0..<(iteration % 5) { await Task.yield() }
                while spy.entered < 2 {
                    if model.helperStatus.actions.contains(.removeHelper) {
                        await model.performHelperAction(.removeHelper)
                    } else {
                        await Task.yield()
                    }
                    if spy.entered >= 2 { break }
                    try? await Task.sleep(for: .milliseconds(1))
                }
            }
            await first.value
            await second.value
            if spy.entered >= 2 { overlaps += 1 }
            connectInside += spy.connectInsideSecondRemoval
        }
        #expect(overlaps > 0)
        #expect(connectInside == 0, "overlaps \(overlaps), connects inside a second removal \(connectInside)")
    }
}

/// A status source that, on every read outside the removing phase, records
/// whether the runtime's removal gate was still closed.
private final class GateCheckingStatusSource: HelperStatusSource, @unchecked Sendable {
    private let lock = NSLock()
    private let inner: FixedHelperStatusSource
    private weak var model: AppModel?
    private var closedOutsideRemoval = 0
    private var reads = 0

    init(_ inner: FixedHelperStatusSource) {
        self.inner = inner
    }

    func watch(_ model: AppModel) { lock.withLock { self.model = model } }
    var closedReads: Int { lock.withLock { closedOutsideRemoval } }
    var checkedReads: Int { lock.withLock { reads } }

    func observe() async -> HelperObservation {
        if let model = lock.withLock({ self.model }) {
            let phase = await MainActor.run { model.helperRemovalPhase }
            if phase != .removing {
                let closed = await model.coordinator.helperRemovalGateClosed
                lock.withLock {
                    reads += 1
                    if closed { closedOutsideRemoval += 1 }
                }
            }
        }
        return await inner.observe()
    }

    func register() async -> HelperRegistrationResult { await inner.register() }
    @MainActor func openSystemSettings() { inner.openSystemSettings() }
}

@Suite("Helper removal gate and phase", .timeLimit(.minutes(1)))
@MainActor
struct HelperRemovalGatePhaseTests {
    @Test("the runtime gate reopens before the removing phase ends, on every outcome")
    func gateOpensBeforePhaseChanges() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        for outcome in [HelperRemovalOutcome.helperUnreachable(.unavailable), .gateRefused, .ledgerOutstanding, .busy] {
            let harness = try await UIHarness.make(profiles: [profile], start: false)
            let status = GateCheckingStatusSource(harness.status)
            var dependencies = AppDependencies(
                profileStore: harness.model.dependencies.profileStore,
                credentialStore: harness.credentialStore,
                helperLeaseService: harness.helper,
                helperStatusSource: status,
                adapters: harness.model.dependencies.adapters,
                clock: ContinuousClock(),
                timeouts: .default
            )
            dependencies.helperRemoval = FixedOutcomeRemoval(outcome)
            let model = AppModel(dependencies: dependencies)
            await model.start()
            status.watch(model)
            await model.performHelperAction(.removeHelper)
            #expect(status.checkedReads > 0)
            #expect(status.closedReads == 0, "outcome \(outcome)")
        }
    }
}

extension HelperRemovalGatePhaseTests {
    @Test("a removal refused for a connected profile reopens the gate before the phase changes")
    func refusalOpensGateFirst() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let harness = try await UIHarness.make(profiles: [profile], start: false)
        for slot in FakeEngineAdapter.allSlots {
            try await harness.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
        }
        let status = GateCheckingStatusSource(harness.status)
        var dependencies = AppDependencies(
            profileStore: harness.model.dependencies.profileStore,
            credentialStore: harness.credentialStore,
            helperLeaseService: harness.helper,
            helperStatusSource: status,
            adapters: harness.model.dependencies.adapters,
            clock: ContinuousClock(),
            timeouts: .default
        )
        dependencies.helperRemoval = FixedOutcomeRemoval(.removed)
        let model = AppModel(dependencies: dependencies)
        await model.start()
        await model.connect(profile.id)
        #expect(await eventually { model.runtimeStates[profile.id]?.attemptID != nil })

        status.watch(model)
        await model.performHelperAction(.removeHelper)
        #expect(model.helperMessage == .helperRemovalBlocked(profiles: [UIFixtures.nameA]))
        #expect(status.checkedReads > 0)
        #expect(status.closedReads == 0)
    }
}

private struct FixedOutcomeRemoval: HelperRemovalSource {
    let outcome: HelperRemovalOutcome

    init(_ outcome: HelperRemovalOutcome) {
        self.outcome = outcome
    }

    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        outcome
    }

    func resume() async -> HelperResumeOutcome {
        .resumed
    }
}
