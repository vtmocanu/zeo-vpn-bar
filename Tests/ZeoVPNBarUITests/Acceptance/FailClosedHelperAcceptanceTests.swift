import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D1 "Fail closed": with no helper transport, startup cleanup must not
/// erase the only record of a lease a previous install may still hold. The
/// helper here is the production one (`AppComposition.make`'s client over the
/// build's transport); only the Keychain is swapped, so the credential sweep
/// never touches the real Keychain.
@Suite("Acceptance: fail-closed helper", .timeLimit(.minutes(1)))
@MainActor
struct FailClosedHelperAcceptanceTests {
    private struct Scenario {
        let paths: ProfileStorePaths
        let live: VPNProfile
        let deleted: VPNProfile
        let liveIntent: OperationReference
        let deletedIntent: OperationReference
    }

    private func scenario() async throws -> Scenario {
        let paths = AccFixtures.temporaryPaths()
        let live = try AccFixtures.profile("Profile A")
        let deleted = try AccFixtures.profile("Profile B")
        let liveIntent = AccFixtures.newOperation()
        let deletedIntent = AccFixtures.newOperation()
        try await AccFixtures.seed(paths, profiles: [live, deleted], intents: [(live.id, liveIntent), (deleted.id, deletedIntent)])
        return Scenario(paths: paths, live: live, deleted: deleted, liveIntent: liveIntent, deletedIntent: deletedIntent)
    }

    /// One app launch over `paths`: production composition, except the Keychain
    /// and (for the control) the helper.
    private func launch(_ paths: ProfileStorePaths, helper: (any HelperLeaseService)? = nil) async -> AppModel {
        let production = AppComposition.make(profileStorePaths: paths)
        let dependencies = AppDependencies(
            profileStore: production.profileStore,
            credentialStore: CredentialStore(backend: InMemoryCredentialBackend()),
            helperLeaseService: helper ?? production.helperLeaseService,
            helperStatusSource: production.helperStatusSource,
            adapters: production.adapters,
            clock: production.clock,
            timeouts: production.timeouts
        )
        let model = AppModel(dependencies: dependencies)
        await model.start()
        return model
    }

    private func recoverStatus(_ entry: CleanupEntry?) -> CleanupStepStatus? {
        entry?.steps.compactMap { step -> CleanupStepStatus? in
            if case .helperLeaseRecover(_, let status) = step { return status }
            return nil
        }.first
    }

    @Test("delete, resume, and two restarts keep every lease intent and the recover step as a retryable unavailable failure")
    func intentsSurviveResumeAcrossRestarts() async throws {
        let s = try await scenario()
        let unavailable = CleanupStepStatus.failed(retryable: true, code: CleanupFailureCode.unavailable.rawValue)
        let owed = ProfileRuntimeState.cleanupPending(CleanupSummary(scope: .leaseRelease, retryable: true, failures: [.helper(.unavailable)]))

        let first = await launch(s.paths)
        try await first.coordinator.deleteProfile(id: s.deleted.id)
        try await first.coordinator.resumeCleanup()
        var store = first.profileStore
        #expect(Set(try await store.leaseIntents()) == [LeaseIntent(profileID: s.live.id, operation: s.liveIntent), LeaseIntent(profileID: s.deleted.id, operation: s.deletedIntent)])
        #expect(recoverStatus(try await store.cleanupEntries().first { $0.profileID == s.deleted.id }) == unavailable)
        #expect(await accEventually { first.runtimeStates[s.live.id] == owed })

        for _ in 0 ..< 2 {
            let next = await launch(s.paths)
            try await next.coordinator.resumeCleanup()
            store = next.profileStore
            #expect(try await store.leaseIntents().count == 2)
            let entries = try await store.cleanupEntries()
            #expect(entries.map(\.profileID) == [s.deleted.id])
            #expect(recoverStatus(entries.first) == unavailable)
            #expect(try await store.profile(id: s.deleted.id) == nil)
            #expect(try await store.profile(id: s.live.id) != nil)
            #expect(await accEventually { next.runtimeStates[s.live.id] == owed })
        }
    }

    @Test("retryCleanup on the production graph also fails closed")
    func explicitRetryFailsClosed() async throws {
        let s = try await scenario()
        let model = await launch(s.paths)
        try await model.coordinator.deleteProfile(id: s.deleted.id)
        try await model.coordinator.retryCleanup(profileID: s.deleted.id)
        try await model.coordinator.retryCleanup(profileID: s.live.id)
        #expect(try await model.profileStore.leaseIntents().count == 2)
        #expect(try await model.profileStore.cleanupEntries().count == 1)
    }

    /// Positive control: the same instruments, with a helper that answers
    /// "already absent", see both intents cleared and the entry removed. So the
    /// green above is a measured "kept", not an instrument that cannot see
    /// erasure.
    @Test("control: a helper answering already-absent erases both intents and the entry")
    func controlAbsentHelperErases() async throws {
        let s = try await scenario()
        let model = await launch(s.paths, helper: AccHelper(releaseReply: .alreadyAbsent))
        try await model.coordinator.deleteProfile(id: s.deleted.id)
        try await model.coordinator.resumeCleanup()
        #expect(try await model.profileStore.leaseIntents().isEmpty)
        #expect(try await model.profileStore.cleanupEntries().isEmpty)
    }
}
