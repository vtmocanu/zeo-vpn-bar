import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D6: deletion is confirmed only by the cleanup records, and owed
/// cleanup stays visible and retryable, including after a restart.
@Suite("Deletion and cleanup", .timeLimit(.minutes(1)))
@MainActor
struct CleanupTests {
    @Test("a completed deletion is confirmed once no cleanup record remains")
    func confirmedDeletion() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: FakeEngineAdapter.loginPassword)

        await h.model.deleteProfile(a.id)

        #expect(h.model.notice == .profileDeleted(name: UIFixtures.nameA))
        #expect(h.model.profiles.map(\.id) == [b.id])
        #expect(h.model.pendingDeletions.isEmpty)
        #expect(h.backend.itemCount == 0)
    }

    @Test("a Keychain failure leaves a visible pending row with no success, and a restart still shows it")
    func keychainFailureStaysVisibleAcrossRestart() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: FakeEngineAdapter.loginPassword)
        h.backend.setDeleteFailure(-25244)

        await h.model.deleteProfile(a.id)

        #expect(h.model.notice == nil)
        #expect(h.model.profiles.isEmpty)
        let row = try #require(h.model.pendingDeletions.first)
        #expect(row.id == a.id)
        #expect(row.name == UIFixtures.nameA)
        #expect(row.steps.map(\.status) == [.failed(retryable: true, code: -25244)])
        #expect(row.steps[0].text.contains("-25244"))
        #expect(!row.hasPermanentFailure)

        let next = await h.restarted()
        let restartedRow = try #require(next.model.pendingDeletions.first)
        #expect(restartedRow.id == a.id)
        #expect(restartedRow.name == nil)
        #expect(restartedRow.title.hasPrefix("Profile "))
        #expect(next.model.notice == nil)

        next.backend.setDeleteFailure(nil)
        await next.model.retryCleanup(a.id)
        #expect(next.model.pendingDeletions.isEmpty)
        #expect(next.model.notice == .cleanupCompleted(name: nil))
    }

    @Test("Retry anyway is offered only for a permanent failure and re-runs it once")
    func retryAnyway() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let op = OperationID()
        let h = try await UIHarness.make(profiles: [a], beforeLoad: { directory in
            let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: directory.deletingLastPathComponent()))
            try await store.load()
            try await store.deleteProfile(id: a.id, cleanupSteps: [
                .credentialSweep(slot: nil, status: .completed),
                .helperLeaseRecover(
                    operation: OperationReference(rawValue: op.rawValue)!,
                    status: .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue)
                ),
            ])
        })
        let row = try #require(h.model.pendingDeletions.first)
        #expect(row.hasPermanentFailure)
        #expect(row.steps[1].text.contains("conflict"))

        // The ordinary retry leaves it.
        await h.model.retryCleanup(a.id)
        #expect(!h.helper.calls.contains(.recover(a.id, op)))
        #expect(h.model.pendingDeletions.count == 1)

        await h.model.retryCleanup(a.id, includingPermanentFailures: true)
        #expect(h.helper.calls.filter { $0 == .recover(a.id, op) }.count == 1)
        #expect(h.model.pendingDeletions.isEmpty)
    }

    @Test("Retry anyway is refused when no step failed permanently")
    func retryAnywayRefusedWithoutPermanentFailure() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        h.backend.setDeleteFailure(-25244)
        await h.model.deleteProfile(a.id)
        let operationsBefore = h.backend.operations.count

        await h.model.retryCleanup(a.id, includingPermanentFailures: true)

        #expect(h.backend.operations.count == operationsBefore)
        #expect(h.model.pendingDeletions.count == 1)
    }

    @Test("an unreleased lease on a live profile shows its lease failure and is retryable; the attempt's own failure cause is not shown")
    func leaseReleaseCleanup() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        for slot in FakeEngineAdapter.allSlots {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: slot)
        }
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { if case .connecting = $0 { return true } else { return false } })
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.authenticated, to: attemptID)
        h.engine.send(.connected, to: attemptID)
        #expect(await h.awaitState(a.id) { $0.isConnected })

        h.helper.replyToRemove(.failed(.unavailable))
        h.helper.replyToRecover(.failed(.unavailable))
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { if case .cleanupPending(let s) = $0 { return s.scope == .leaseRelease } else { return false } })
        #expect(RuntimeText.state(h.state(a.id)!) == "Cleanup pending")
        let summary = try #require(h.model.leaseReleaseCleanup(a.id))
        #expect(summary.failures == [.helper(.unavailable)])
        #expect(summary.failures.map(UIText.cleanupFailure) == ["Helper lease: helper unavailable"])
        #expect(h.model.connectControl(for: a) == .connect)

        h.helper.replyToRecover(.alreadyAbsent)
        await h.model.retryCleanup(a.id)
        #expect(await h.awaitState(a.id) { $0 == .disconnected })
        #expect(try await h.model.profileStore.leaseIntents().isEmpty)
    }

    @Test("a non-retryable unreleased lease still offers Retry cleanup, which re-runs recovery; Retry anyway does not apply")
    func nonRetryableLeaseReleaseOffersRetry() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        for slot in FakeEngineAdapter.allSlots {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: slot)
        }
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { if case .connecting = $0 { return true } else { return false } })
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.authenticated, to: attemptID)
        h.engine.send(.connected, to: attemptID)
        #expect(await h.awaitState(a.id) { $0.isConnected })

        h.helper.replyToRemove(.failed(.protocolError(.conflict)))
        await h.model.disconnect(a.id)
        #expect(await eventually { h.model.leaseReleaseCleanup(a.id)?.retryable == false })

        // Retry anyway is only for pending deletions: refused here.
        let before = h.helper.calls.count
        await h.model.retryCleanup(a.id, includingPermanentFailures: true)
        #expect(h.helper.calls.count == before)

        await h.model.retryCleanup(a.id)
        #expect(h.helper.calls.count == before + 1)
        #expect(h.helper.calls.last.map { if case .recover(a.id, _) = $0 { return true } else { return false } } == true)
        #expect(await h.awaitState(a.id) { $0 == .disconnected })
        #expect(h.model.leaseReleaseCleanup(a.id) == nil)
    }
}
