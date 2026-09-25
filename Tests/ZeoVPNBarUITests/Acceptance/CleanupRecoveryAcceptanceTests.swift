import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D8 + A1 (manifest restore keeps the corrupt original; same-session
/// removal) and D9 + A3 R1b-4 (explicit retry including permanent failures),
/// driven through the model's coordinator and store as the UI reaches them.
@Suite("Acceptance: cleanup records and permanent retry", .timeLimit(.minutes(1)))
@MainActor
struct CleanupRecoveryAcceptanceTests {
    static let corruptManifest = Data("{\"acc-sentinel\":\"corrupt-manifest-5e13\",".utf8)

    private func files(_ paths: ProfileStorePaths) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: AccFixtures.storeDirectory(paths), includingPropertiesForKeys: nil)
    }

    /// Files other than the live manifest whose bytes are the corrupt manifest.
    private func retainedCorruptCopies(_ paths: ProfileStorePaths) throws -> [URL] {
        try files(paths)
            .filter { $0.lastPathComponent != "cleanup-manifest.json" }
            .filter { (try? Data(contentsOf: $0)) == Self.corruptManifest }
    }

    private func manifestURL(_ paths: ProfileStorePaths) -> URL {
        AccFixtures.storeDirectory(paths).appendingPathComponent("cleanup-manifest.json")
    }

    // MARK: D8 + A1

    @Test("a corrupt manifest blocks every cleanup path untouched; restore keeps the corrupt bytes, brings back the pending deletion, and the copy is removable once, this session only")
    func manifestRecoveryJourney() async throws {
        let paths = AccFixtures.temporaryPaths()
        let live = try AccFixtures.profile("Profile A")
        let doomed = try AccFixtures.profile("Profile B")
        let liveIntent = AccFixtures.newOperation()
        try await AccFixtures.seed(paths, profiles: [live, doomed], intents: [(live.id, liveIntent), (doomed.id, AccFixtures.newOperation())])

        // Session 1: the helper is unavailable, so the deletion stays owed.
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        try await first.model.coordinator.deleteProfile(id: doomed.id)
        #expect(try await first.model.profileStore.cleanupEntries().map(\.profileID) == [doomed.id])

        try Self.corruptManifest.write(to: manifestURL(paths))

        // Session 2: manifest in recovery.
        let helper = AccHelper()
        let second = AccRig.make(paths: paths, helper: helper)
        await second.model.start()
        let store = second.model.profileStore
        #expect(await store.manifestState == .recovery)
        #expect(await store.state == .ready)
        #expect(try await store.profiles().map(\.id) == [live.id])

        let refused = RuntimeError.cleanupUnavailable(.manifestRecovery)
        let coordinator = second.model.coordinator
        await #expect(throws: refused) { try await coordinator.resumeCleanup() }
        await #expect(throws: refused) { try await coordinator.retryCleanup(profileID: doomed.id) }
        await #expect(throws: refused) { try await coordinator.retryCleanup(profileID: doomed.id, includingPermanentFailures: true) }
        await #expect(throws: refused) { try await coordinator.deleteProfile(id: live.id) }
        #expect(helper.calls.isEmpty)
        #expect(try Data(contentsOf: manifestURL(paths)) == Self.corruptManifest)
        #expect(try retainedCorruptCopies(paths).isEmpty)
        await #expect(throws: ProfileStoreError.notInRecovery) { try await store.discardRetainedCorruptManifest() }

        try await store.restoreManifestFromBackup()

        #expect(await store.manifestState == .ready)
        let copies = try retainedCorruptCopies(paths)
        #expect(copies.count == 1)
        #expect(copies.first?.lastPathComponent.hasPrefix("cleanup-manifest.corrupt-") == true)
        #expect(try Data(contentsOf: manifestURL(paths)) != Self.corruptManifest)
        #expect(try await store.cleanupEntries().map(\.profileID) == [doomed.id])
        #expect(try await store.leaseIntents().contains(LeaseIntent(profileID: live.id, operation: liveIntent)))

        // Cleanup runs again once the records are back.
        try await coordinator.resumeCleanup()
        #expect(helper.count(.recover(doomed.id)) == 1)
        #expect(helper.count(.recover(live.id)) == 1)

        try await store.discardRetainedCorruptManifest()
        #expect(try retainedCorruptCopies(paths).isEmpty)
        #expect(try await store.cleanupEntries().map(\.profileID) == [doomed.id])
        await #expect(throws: ProfileStoreError.notInRecovery) { try await store.discardRetainedCorruptManifest() }

        // Session 3: nothing retained, nothing to remove, records intact.
        let third = AccRig.make(paths: paths, helper: AccHelper())
        await third.model.start()
        #expect(await third.model.profileStore.manifestState == .ready)
        await #expect(throws: ProfileStoreError.notInRecovery) { try await third.model.profileStore.discardRetainedCorruptManifest() }
        #expect(try await third.model.profileStore.cleanupEntries().map(\.profileID) == [doomed.id])
    }

    /// The store repairs a 0500 directory back to 0700 before writing, so the
    /// directory is made immutable instead. This pins "a failed restore leaves
    /// recovery and the corrupt bytes as they were"; it fails before either
    /// write, so it cannot tell copy-then-install from install-then-copy.
    @Test("a restore in a directory it cannot write fails, leaving the corrupt manifest byte-identical and still in recovery")
    func restoreFailsClosedWhenTheCopyCannotBeWritten() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        try await first.model.coordinator.deleteProfile(id: doomed.id)
        try Self.corruptManifest.write(to: manifestURL(paths))

        let rig = AccRig.make(paths: paths, helper: AccHelper())
        await rig.model.start()
        let directory = AccFixtures.storeDirectory(paths)
        try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: directory.path)
        defer { try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: directory.path) }

        await #expect(throws: ProfileStoreError.self) { try await rig.model.profileStore.restoreManifestFromBackup() }

        try FileManager.default.setAttributes([.immutable: false], ofItemAtPath: directory.path)
        #expect(await rig.model.profileStore.manifestState == .recovery)
        #expect(try Data(contentsOf: manifestURL(paths)) == Self.corruptManifest)
        #expect(try retainedCorruptCopies(paths).isEmpty)
    }

    // MARK: D9

    @Test("a permanently failed step is re-run only by the confirmed retry: never by resume, plain retry, or a restart")
    func permanentStepNeedsTheConfirmedRetry() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let helper = AccHelper(releaseReply: .failed(.protocolError(.conflict)))
        let backend = InMemoryCredentialBackend()
        backend.setDeleteFailure(-25_293)
        let rig = AccRig.make(paths: paths, backend: backend, helper: helper)
        await rig.model.start()
        let coordinator = rig.model.coordinator
        // start() already resumed once (the intent was then a live profile's).
        let startup = helper.count(.recover(doomed.id))
        #expect(startup == 1)
        let recovers = { helper.count(.recover(doomed.id)) - startup }
        let sweeps = { backend.operations.filter { if case .deleteAll = $0 { return true } else { return false } }.count }

        try await coordinator.deleteProfile(id: doomed.id)
        #expect(recovers() == 1)
        #expect(sweeps() == 1)
        let mixed = ProfileRuntimeState.cleanupPending(CleanupSummary(scope: .profileDeletion, retryable: false, failures: [.credential(status: -25_293), .helper(.conflict)]))
        #expect(await rig.wait(doomed.id) { $0 == mixed })

        // Plain retry and resume re-run the retryable sweep, never the conflict.
        try await coordinator.retryCleanup(profileID: doomed.id)
        try await coordinator.retryCleanup(profileID: doomed.id, includingPermanentFailures: false)
        try await coordinator.resumeCleanup()
        #expect(sweeps() == 4)
        #expect(recovers() == 1)

        backend.setDeleteFailure(nil)
        try await coordinator.retryCleanup(profileID: doomed.id)
        #expect(sweeps() == 5)
        #expect(recovers() == 1)
        let permanentOnly = ProfileRuntimeState.cleanupPending(CleanupSummary(scope: .profileDeletion, retryable: false, failures: [.helper(.conflict)]))
        #expect(await rig.wait(doomed.id) { $0 == permanentOnly })

        // Restart: still owed, still not re-run, still visible.
        let restarted = AccRig.make(paths: paths, backend: backend, helper: helper)
        await restarted.model.start()
        try await restarted.model.coordinator.resumeCleanup()
        #expect(recovers() == 1)
        #expect(await restarted.wait(doomed.id) { $0 == permanentOnly })

        // Confirmed retry: exactly one more attempt; a still-failing step stays.
        try await restarted.model.coordinator.retryCleanup(profileID: doomed.id, includingPermanentFailures: true)
        #expect(recovers() == 2)
        #expect(sweeps() == 5)
        let entry = try #require(try await restarted.model.profileStore.cleanupEntries().first)
        #expect(entry.steps.last?.status == .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue))
        #expect(await restarted.wait(doomed.id) { $0 == permanentOnly })

        // The helper now reports it gone: the confirmed retry finishes the entry.
        helper.setReleaseReply(.alreadyAbsent)
        try await restarted.model.coordinator.retryCleanup(profileID: doomed.id, includingPermanentFailures: true)
        #expect(recovers() == 3)
        #expect(sweeps() == 5)
        #expect(try await restarted.model.profileStore.cleanupEntries().isEmpty)
        #expect(try await restarted.model.profileStore.leaseIntents().isEmpty)
    }

    /// A3 R1b-4: for a live profile's own-intent conflict, plain "Retry
    /// cleanup" does re-run recovery, which is why the UI must offer it even
    /// when the summary is not retryable.
    @Test("a live profile's non-retryable lease release is re-run by the plain retry")
    func liveLeaseReleaseRetriesWithoutTheFlag() async throws {
        let paths = AccFixtures.temporaryPaths()
        let live = try AccFixtures.profile("Profile A")
        try await AccFixtures.seed(paths, profiles: [live], intents: [(live.id, AccFixtures.newOperation())])
        let helper = AccHelper(releaseReply: .failed(.protocolError(.conflict)))
        let rig = AccRig.make(paths: paths, helper: helper)
        await rig.model.start()
        let recover = AccHelper.Call.recover(live.id)

        // start() resumed cleanup (D1 start order): that is the first recover.
        let blocked = ProfileRuntimeState.cleanupPending(CleanupSummary(scope: .leaseRelease, retryable: false, failures: [.helper(.conflict)]))
        #expect(await rig.wait(live.id) { $0 == blocked })
        #expect(helper.count(recover) == 1)

        try await rig.model.coordinator.retryCleanup(profileID: live.id)
        #expect(helper.count(recover) == 2)
        #expect(await rig.wait(live.id) { $0 == blocked })

        helper.setReleaseReply(.alreadyAbsent)
        try await rig.model.coordinator.retryCleanup(profileID: live.id)
        #expect(helper.count(recover) == 3)
        #expect(await rig.wait(live.id) { $0 == .disconnected })
        #expect(try await rig.model.profileStore.leaseIntents().isEmpty)
        #expect(try await rig.model.profileStore.profile(id: live.id) != nil)
    }
}
