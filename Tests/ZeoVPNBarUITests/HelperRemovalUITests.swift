import Foundation
import HelperClient
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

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
        // A read of its own each time: one that still runs began before the change.
        rig.harness.status.set(HelperObservation(registration: .notFound, probe: nil))
        await rig.model.refreshHelperStatus(startingNewRead: true)
        #expect(rig.model.helperStatus == .notInstalled)
        #expect(rig.model.profilesWithLeaseRecords == [a.id])
        #expect(try await rig.model.profileStore.leaseIntents().map(\.profileID) == [a.id])

        // With the helper installed, the note makes no reinstall claim.
        rig.harness.status.set(FixedHelperStatusSource.ready)
        await rig.model.refreshHelperStatus(startingNewRead: true)
        #expect(rig.model.leaseRecordsNotice == "Helper lease records for this profile are outstanding.")
        let installed = try #require(rig.model.leaseCleanupLines(a.id, state: stranded))
        #expect(installed.headline == nil)
        #expect(installed.details == ["The helper lease of the last connection was not released.", "Helper lease: helper unavailable"])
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

    @Test("a transient notFound, unreachable or unavailable read keeps manual recovery for the next paused read",
          arguments: [
              HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted),
              HelperObservation(registration: .enabled, probe: .malformedResponse),
              HelperObservation(registration: .unknown, probe: nil),
              HelperObservation(registration: .notFound, probe: nil),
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

    @Test("manual recovery ends when the helper is ready or explicitly notRegistered",
          arguments: [
              (FixedHelperStatusSource.ready, HelperStatus.ready(activeLeaseCount: 0)),
              (HelperObservation(registration: .notRegistered, probe: nil), .notInstalled),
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
