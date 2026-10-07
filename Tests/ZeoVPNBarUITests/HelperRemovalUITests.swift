import Foundation
import HelperClient
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

// MARK: Doubles

/// A scripted helper lifecycle and service seam. Begin moves the helper to
/// quiescing; the service call flips registration to not registered.
private final class UIRemovalHelper: HelperLifecycleCalls, HelperServiceUnregistering, @unchecked Sendable {
    private let lock = NSLock()
    private let status: FixedHelperStatusSource
    private var log: [String] = []
    private var beginReply: Result<BeginUnregisterResult, PrivilegedHelperClientError> = .success(
        try! BeginUnregisterResult(outcome: .complete, leases: [])
    )
    private var cancelReply: Result<CancelUnregisterResult, PrivilegedHelperClientError> = .success(
        CancelUnregisterResult(outcome: .active)
    )
    private var quiescing = false
    /// Runs inside begin, on the main actor, before the reply.
    var duringBegin: (@MainActor () async -> Void)?
    /// Runs inside the service call, on the main actor.
    var duringService: (@MainActor () async -> Void)?

    init(status: FixedHelperStatusSource) {
        self.status = status
    }

    var calls: [String] { lock.withLock { log } }
    func replyToBegin(_ reply: Result<BeginUnregisterResult, PrivilegedHelperClientError>) { lock.withLock { beginReply = reply } }
    func replyToCancel(_ reply: Result<CancelUnregisterResult, PrivilegedHelperClientError>) { lock.withLock { cancelReply = reply } }

    func negotiate() async throws -> NegotiateResult {
        try NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: SupportedProtocolVersions([1]))
    }

    func health() async throws -> HealthResult {
        let mode: HelperMode = lock.withLock {
            log.append("health")
            return quiescing ? .quiescing : .active
        }
        return try HealthResult(mode: mode, buildVersion: HelperBuildVersion(rawValue: "0.0.1")!, activeLeaseCount: 0)
    }

    func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult {
        if let duringBegin { await duringBegin() }
        let reply = lock.withLock {
            log.append("begin")
            quiescing = true
            return beginReply
        }
        status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        return try reply.get()
    }

    func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult {
        let reply = lock.withLock {
            log.append("cancel")
            return cancelReply
        }
        let result = try reply.get()
        lock.withLock { quiescing = false }
        status.set(FixedHelperStatusSource.ready)
        return result
    }

    func unregisterService(after result: BeginUnregisterResult, health: HealthResult) async throws {
        lock.withLock { log.append("service") }
        if let duringService { await duringService() }
        status.set(HelperObservation(registration: .notRegistered, probe: nil))
    }
}

/// A model over the UI harness's stores and doubles, with a real removal actor.
@MainActor
private struct RemovalRig {
    let harness: UIHarness
    let helper: UIRemovalHelper
    let model: AppModel

    static func make(
        profiles: [VPNProfile] = [],
        removal: ((UIRemovalHelper) -> any HelperRemovalSource)? = nil,
        beforeLoad: ((URL) async throws -> Void)? = nil
    ) async throws -> RemovalRig {
        let harness = try await UIHarness.make(profiles: profiles, beforeLoad: beforeLoad, start: false)
        let helper = UIRemovalHelper(status: harness.status)
        var dependencies = harness.model.dependencies
        dependencies.helperRemoval = removal?(helper) ?? HelperRemoval(lifecycle: helper, service: helper)
        let model = AppModel(dependencies: dependencies)
        await model.start()
        return RemovalRig(harness: harness, helper: helper, model: model)
    }

    func connect(_ profile: VPNProfile) async throws {
        for slot in FakeEngineAdapter.allSlots {
            try await harness.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
        }
        await model.connect(profile.id)
        #expect(await eventually { model.runtimeStates[profile.id]?.attemptID != nil })
        let attemptID = try #require(model.runtimeStates[profile.id]?.attemptID)
        #expect(await eventually { harness.engine.session(attemptID) != nil })
        harness.engine.send(.authenticated, to: attemptID)
        harness.engine.send(.connected, to: attemptID)
        #expect(await eventually { model.runtimeStates[profile.id]?.isConnected ?? false })
    }

    /// Connects then disconnects with the lease release failing, leaving one
    /// lease intent in the ledger.
    func leaveLeaseIntent(_ profile: VPNProfile) async throws {
        try await connect(profile)
        harness.helper.replyToRemove(.failed(.unavailable))
        harness.helper.replyToRecover(.failed(.unavailable))
        await model.disconnect(profile.id)
        #expect(await eventually {
            if case .cleanupPending = model.runtimeStates[profile.id] { return true }
            return false
        })
        #expect(try await model.profileStore.leaseIntents().map(\.profileID) == [profile.id])
    }
}

/// A removal source that answers each remove with the next scripted outcome.
private final class ScriptedRemovalOutcomes: HelperRemovalSource, @unchecked Sendable {
    private let lock = NSLock()
    private var outcomes: [HelperRemovalOutcome]

    init(_ outcomes: [HelperRemovalOutcome]) {
        self.outcomes = outcomes
    }

    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        lock.withLock { outcomes.count > 1 ? outcomes.removeFirst() : outcomes[0] }
    }

    func resume() async -> HelperResumeOutcome {
        .resumed
    }
}

// MARK: Tests

@Suite("Helper removal UI", .timeLimit(.minutes(1)))
@MainActor
struct HelperRemovalUITests {
    @Test("Remove on a ready helper runs begin, a fresh health read, the service call, and ends not installed")
    func removesAReadyHelper() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [profile])
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.helperStatus.actions == [.removeHelper])

        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.helper.calls == ["begin", "health", "service"])
        #expect(rig.model.helperStatus == .notInstalled)
        #expect(rig.model.helperMessage == nil)
        #expect(rig.model.connectControl(for: profile) == .unavailable(.helperNotReady))
    }

    @Test("Remove is refused while a profile is connected, naming it, and never reaches the helper")
    func refusedWhileConnected() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let rig = try await RemovalRig.make(profiles: [a, b])
        try await rig.connect(a)

        #expect(rig.model.profilesBlockingHelperRemoval() == [UIFixtures.nameA])
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperMessage == .helperRemovalBlocked(profiles: [UIFixtures.nameA]))
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.connectControl(for: a) == .disconnect)
        // The refusal reopened the runtime's gate.
        #expect(rig.model.connectControl(for: b) == .connect)
        _ = try await rig.model.coordinator.connect(profileID: b.id)
    }

    @Test("the refusal asks the runtime, not a mirrored state that lags it")
    func refusalUsesTheRuntime() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.connect(a)
        // A stale mirror would let the view's pre-check pass.
        rig.model.runtimeStates[a.id] = .disconnected
        #expect(rig.model.profilesBlockingHelperRemoval().isEmpty)

        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperMessage == .helperRemovalBlocked(profiles: [UIFixtures.nameA]))
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
    }

    @Test("during removal Connect is refused and a racing status read cannot bring back ready")
    func connectRefusedDuringRemoval() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [profile])
        let model = rig.model
        var seen: [(HelperStatus, ConnectControl)] = []
        rig.helper.duringBegin = {
            // An activation refresh lands mid-removal while the helper still
            // reports ready.
            await model.refreshHelperStatus()
            seen.append((model.helperStatus, model.connectControl(for: profile)))
            await model.connect(profile.id)
        }
        rig.helper.duringService = {
            await model.refreshHelperStatus()
            seen.append((model.helperStatus, model.connectControl(for: profile)))
        }
        await model.performHelperAction(.removeHelper)
        #expect(seen.map(\.0) == [.removing, .removing])
        #expect(seen.map(\.1) == [.unavailable(.helperNotReady), .unavailable(.helperNotReady)])
        #expect(rig.harness.helper.calls.isEmpty)
        #expect(model.helperStatus == .notInstalled)
    }

    @Test("an outstanding lease record stops removal as incomplete, naming the profile; Retry after cleanup removes")
    func incompleteThenRetry() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.leaveLeaseIntent(a)

        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: [a.id]))
        #expect(rig.model.helperStatus.actions == [.retryRemoval, .removeAnyway])
        #expect(rig.model.helperRemovalIncompleteNames() == [UIFixtures.nameA])
        #expect(UIText.removeAnywayWarning(rig.model.helperRemovalIncompleteNames()).contains(UIFixtures.nameA))
        #expect(UIText.removeAnywayWarning([]).contains("reinstalled"))
        #expect(!rig.helper.calls.contains("service"))
        #expect(rig.model.connectControl(for: a) == .unavailable(.helperNotReady))

        // A status read keeps the incomplete state while the helper is paused.
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: [a.id]))

        // The drain on retry clears the record.
        rig.harness.helper.replyToRecover(.alreadyAbsent)
        await rig.model.performHelperAction(.retryRemoval)
        #expect(try await rig.model.profileStore.leaseIntents().isEmpty)
        #expect(rig.helper.calls.filter { $0 == "service" }.count == 1)
        #expect(rig.model.helperStatus == .notInstalled)
    }

    @Test("Remove Anyway proceeds with the record left, and the not-installed banner says it clears on reinstall")
    func removeAnyway() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.leaveLeaseIntent(a)
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: [a.id]))

        await rig.model.performHelperAction(.removeAnyway)
        #expect(rig.helper.calls.filter { $0 == "begin" }.count == 2)
        #expect(rig.helper.calls.last == "service")
        #expect(rig.model.helperStatus == .notInstalled)
        #expect(rig.model.profilesWithLeaseRecords == [a.id])
        #expect(rig.model.leaseRecordsNotice.hasSuffix("They clear when the helper is reinstalled."))
        // The reviewer's state: the stranded profile's release failure is
        // still recorded, and its section must not say the lease was not
        // released.
        let stranded = try #require(rig.model.runtimeStates[a.id])
        #expect(rig.model.leaseReleaseCleanup(a.id) != nil)
        let lines = try #require(rig.model.leaseCleanupLines(a.id, state: stranded))
        #expect(lines.headline == "Helper lease records for this profile are outstanding. They clear when the helper is reinstalled.")
        #expect(lines.details.isEmpty)

        // A missing registration record is also installable, but never proves
        // that the outstanding app-side lease intent may be discarded.
        rig.harness.status.set(HelperObservation(registration: .notFound, probe: nil))
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .notInstalled)
        #expect(rig.model.profilesWithLeaseRecords == [a.id])
        #expect(try await rig.model.profileStore.leaseIntents().map(\.profileID) == [a.id])

        // With the helper installed, the note makes no reinstall claim.
        rig.harness.status.set(FixedHelperStatusSource.ready)
        await rig.model.refreshHelperStatus()
        #expect(rig.model.leaseRecordsNotice == "Helper lease records for this profile are outstanding.")
        let installed = try #require(rig.model.leaseCleanupLines(a.id, state: stranded))
        #expect(installed.headline == "The helper lease of the last connection was not released.")
        #expect(installed.details == ["Helper lease: helper unavailable"])
    }

    @Test("Remove Anyway is refused while a profile has an attempt, naming it")
    func removeAnywayRefusedWithAttempt() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.leaveLeaseIntent(a)
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: [a.id]))

        // An attempt started below the UI, which no longer offers Connect. Its
        // own-intent recovery must succeed, or the attempt ends at once.
        rig.harness.helper.replyToRecover(.alreadyAbsent)
        _ = try await rig.model.coordinator.connect(profileID: a.id)
        #expect(await rig.model.coordinator.state(of: a.id).attemptID != nil)

        await rig.model.performHelperAction(.removeAnyway)
        #expect(rig.model.helperMessage == .helperRemovalBlocked(profiles: [UIFixtures.nameA]))
        #expect(rig.helper.calls.filter { $0 == "begin" }.count == 1)
        #expect(!rig.helper.calls.contains("service"))
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: [a.id]))
    }

    @Test("Remove Anyway is offered only when removal is incomplete")
    func removeAnywayOnlyWhenIncomplete() async throws {
        let rig = try await RemovalRig.make()
        await rig.model.performHelperAction(.removeAnyway)
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
    }

    @Test("three failed begins need attention: only Resume and Check Again, which keeps the state")
    func capNeedsAttention() async throws {
        let rig = try await RemovalRig.make()
        let partial = try BeginUnregisterResult(
            outcome: .partial,
            leases: [LeaseCleanupResult(leaseID: LeaseID(), outcome: .failed(.cleanupFailed))]
        )
        rig.helper.replyToBegin(.success(partial))
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .paused)
        #expect(rig.model.helperMessage == .helperRemovalCleanupFailed(failedLeases: 1, attemptsRemaining: 2))
        #expect(rig.model.helperStatus.actions == [.resumeHelper, .removeHelper])
        await rig.model.performHelperAction(.removeHelper)
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.retryLimitReached))
        #expect(rig.model.helperStatus.actions == [.resumeHelper, .checkAgain])

        await rig.model.performHelperAction(.removeHelper)
        await rig.model.performHelperAction(.checkAgain)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.retryLimitReached))
        #expect(rig.helper.calls.filter { $0 == "begin" }.count == 3)

        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.helper.calls.last == "cancel")
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.helperStatus.actions == [.removeHelper])
    }

    @Test("a permanent cleanup failure needs attention at once")
    func permanentNeedsAttention() async throws {
        let rig = try await RemovalRig.make()
        let partial = try BeginUnregisterResult(
            outcome: .partial,
            leases: [LeaseCleanupResult(leaseID: LeaseID(), outcome: .failed(.ownershipMismatch))]
        )
        rig.helper.replyToBegin(.success(partial))
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.permanentCleanupFailure))
        #expect(!rig.model.helperStatus.summary.isEmpty)
    }

    @Test("a resume refused as quiescing needs manual recovery; Resume stays user-triggered, one call per press")
    func resumeAndManualRecovery() async throws {
        let rig = try await RemovalRig.make(removal: { HelperRemoval(lifecycle: $0, service: $0) })
        rig.harness.status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .paused)

        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))
        #expect(rig.model.helperStatus.actions == [.resumeHelper, .checkAgain])
        #expect(rig.helper.calls.filter { $0 == "cancel" }.count == 1)
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.helper.calls.filter { $0 == "cancel" }.count == 2)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))

        // Check Again while the helper still reports paused keeps the state.
        await rig.model.performHelperAction(.checkAgain)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))

        // The helper reported gone: the phase clears.
        rig.harness.status.set(HelperObservation(registration: .notRegistered, probe: nil))
        await rig.model.performHelperAction(.checkAgain)
        #expect(rig.model.helperStatus == .notInstalled)
        #expect(rig.model.helperRemovalPhase == nil)
    }

    @Test("manual recovery clears once the helper is repaired: ready restores Connect")
    func manualRecoveryClearsWhenRepaired() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [profile])
        rig.harness.status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        await rig.model.refreshHelperStatus()
        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))

        // Repaired outside the app and active again.
        rig.harness.status.set(FixedHelperStatusSource.ready)
        await rig.model.performHelperAction(.checkAgain)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.connectControl(for: profile) == .connect)
        #expect(rig.model.helperRemovalPhase == nil)
    }

    @Test("a transient unreachable or unavailable read keeps manual recovery for the next paused read",
          arguments: [
              HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted),
              HelperObservation(registration: .enabled, probe: .malformedResponse),
              HelperObservation(registration: .unknown, probe: nil),
          ])
    func transientReadKeepsManualRecovery(blip: HelperObservation) async throws {
        let rig = try await RemovalRig.make()
        let paused = HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0))
        rig.harness.status.set(paused)
        await rig.model.refreshHelperStatus()
        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))

        rig.harness.status.set(blip)
        await rig.model.refreshHelperStatus()
        #expect(!rig.model.helperStatus.actions.contains(.removeHelper))
        rig.harness.status.set(paused)
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))
    }

    @Test("manual recovery ends when the helper is ready or has no registration record",
          arguments: [
              (FixedHelperStatusSource.ready, HelperStatus.ready(activeLeaseCount: 0)),
              (HelperObservation(registration: .notRegistered, probe: nil), .notInstalled),
              (HelperObservation(registration: .notFound, probe: nil), .notInstalled),
          ])
    func manualRecoveryEnds(observation: HelperObservation, expected: HelperStatus) async throws {
        let rig = try await RemovalRig.make()
        let paused = HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0))
        rig.harness.status.set(paused)
        await rig.model.refreshHelperStatus()
        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))

        rig.harness.status.set(observation)
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == expected)
        rig.harness.status.set(paused)
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .paused)
    }

    @Test("manual recovery, repaired but still paused: Resume is offered and resumes")
    func manualRecoveryRepairedButPaused() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [profile])
        rig.harness.status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        await rig.model.refreshHelperStatus()
        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.model.helperStatus.actions.contains(.resumeHelper))

        rig.helper.replyToCancel(.success(CancelUnregisterResult(outcome: .active)))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.connectControl(for: profile) == .connect)
    }

    @Test("a busy removal restores the phase it replaced")
    func busyRestoresPhase() async throws {
        let rig = try await RemovalRig.make(removal: { _ in ScriptedRemovalOutcomes([.ledgerOutstanding, .busy]) })
        rig.harness.status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        await rig.model.refreshHelperStatus()
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: []))

        await rig.model.performHelperAction(.retryRemoval)
        #expect(rig.model.helperMessage == .helperRemovalBusy)
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: []))
    }

    @Test("with the cleanup records damaged, removal stops as incomplete with unreadable records")
    func unreadableRecords() async throws {
        let rig = try await RemovalRig.make(beforeLoad: { directory in
            try Data("not json".utf8).write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        #expect(rig.model.manifestInRecovery)
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperStatus == .removalIncomplete(profiles: nil))
        #expect(rig.model.helperRemovalIncompleteNames() == nil)
        #expect(!rig.helper.calls.contains("service"))
    }

    @Test("unreadable lease records say so rather than naming \"some profiles\"")
    func unreadableRecordsCopy() {
        #expect(HelperStatus.removalIncomplete(profiles: nil).summary.contains("could not be read"))
        #expect(!HelperStatus.removalIncomplete(profiles: nil).summary.contains("some profiles"))
        #expect(UIText.removeAnywayWarning(nil).contains("could not be read"))
        #expect(HelperStatus.overlay(.paused, phase: .incomplete(nil)) == .removalIncomplete(profiles: nil))
    }

    @Test("the removal-related copy says what the user must do")
    func copy() {
        #expect(UIMessage.helperRemovalNotConfirmed.text.contains("Choose Remove Helper to try again."))
        #expect(UIMessage.runtime(.helperRemovalInProgress).text == "Connecting waits until the helper removal finishes.")
        #expect(HelperStatus.removalNeedsAttention(.retryLimitReached).summary.contains("removal failed \(HelperRemoval.retryCap) times in a row"))
    }

    @Test("a paused helper offers Resume, which re-enables Connect")
    func resumeFromPaused() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [profile])
        rig.harness.status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        await rig.model.refreshHelperStatus()
        #expect(rig.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        await rig.model.performHelperAction(.resumeHelper)
        #expect(rig.helper.calls == ["cancel"])
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.connectControl(for: profile) == .connect)
    }

    @Test("the runtime gate reopens after a removal that did not remove")
    func gateReopens() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a], removal: { _ in HelperRemovalNotIncluded() })
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperMessage == .helperUnreachable(.unavailable))
        _ = try await rig.model.coordinator.connect(profileID: a.id)
        #expect(await rig.model.coordinator.state(of: a.id).attemptID != nil)
    }

    @Test("when another removal holds the runtime's gate, Remove reports busy and never reaches the helper")
    func gateHeldElsewhereIsBusy() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        let held = try #require(await rig.model.coordinator.beginHelperRemoval())
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.model.helperMessage == .helperRemovalBusy)
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        // The refusal did not take or release the other removal's gate.
        await #expect(throws: RuntimeError.helperRemovalInProgress) {
            try await rig.model.coordinator.connect(profileID: a.id)
        }
        await rig.model.coordinator.endHelperRemoval(held.token)
    }

    @Test("builds without the helper lane remove nothing")
    func notIncluded() async throws {
        let rig = try await RemovalRig.make(removal: { _ in HelperRemovalNotIncluded() })
        await rig.model.performHelperAction(.removeHelper)
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperMessage == .helperUnreachable(.unavailable))
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
    }

    @Test("the status overlay: removing always wins; other phases show only over paused or ready")
    func overlay() {
        let id = ProfileID()
        let observed: [HelperStatus] = [.notIncludedInThisBuild, .notInstalled, .unavailable, .paused, .ready(activeLeaseCount: 0)]
        for status in observed {
            #expect(HelperStatus.overlay(status, phase: nil) == status)
            #expect(HelperStatus.overlay(status, phase: .removing) == .removing)
            #expect(HelperStatus.overlay(status, phase: .incomplete([id])) == (status == .paused ? .removalIncomplete(profiles: [id]) : status))
            let attention = HelperStatus.overlay(status, phase: .needsAttention(.retryLimitReached))
            let shows = status == .paused || status == .ready(activeLeaseCount: 0)
            #expect(attention == (shows ? .removalNeedsAttention(.retryLimitReached) : status))
            let manual = HelperStatus.overlay(status, phase: .needsAttention(.manualRecovery))
            #expect(manual == (status == .paused ? .removalNeedsAttention(.manualRecovery) : status))
        }
        for status in [HelperStatus.removing, .removalIncomplete(profiles: []), .removalNeedsAttention(.manualRecovery)] {
            #expect(!status.allowsPrivilegedActions)
        }
    }
}
