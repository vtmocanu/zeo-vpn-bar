import CredentialStore
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime
@testable import ProfileStore

/// Brief D9: an explicit user retry that also re-runs steps that failed
/// non-retryably. Nothing else re-runs them.
@Suite("Retry including permanent failures", .timeLimit(.minutes(1)))
struct PermanentCleanupRetryTests {
    private static func permanentlyFailedDeletion() async throws -> (RuntimeHarness, ProfileID, OperationID) {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a])
        let op = OperationID()
        let reference = try #require(OperationReference(rawValue: op.rawValue))
        try await h.profileStore.deleteProfile(id: a.id, cleanupSteps: [
            .credentialSweep(slot: nil, status: .completed),
            .helperLeaseRecover(
                operation: reference,
                status: .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue)
            ),
        ])
        return (h, a.id, op)
    }

    @Test("retryCleanup and resumeCleanup leave a permanently failed step untouched")
    func ordinaryRetryDoesNotRerunPermanentFailures() async throws {
        let (h, id, op) = try await Self.permanentlyFailedDeletion()
        let before = try await h.profileStore.cleanupEntries()

        try await h.coordinator.retryCleanup(profileID: id)
        try await h.coordinator.resumeCleanup()

        #expect(!h.helper.calls.contains(.recover(id, op)))
        #expect(try await h.profileStore.cleanupEntries() == before)
    }

    @Test("the explicit retry re-runs a permanently failed step and a success removes the entry")
    func explicitRetryRerunsAndCompletes() async throws {
        let (h, id, op) = try await Self.permanentlyFailedDeletion()
        h.helper.scriptRecover(.alreadyAbsent)

        try await h.coordinator.retryCleanup(profileID: id, includingPermanentFailures: true)

        #expect(h.helper.calls.filter { $0 == .recover(id, op) }.count == 1)
        #expect(try await h.profileStore.cleanupEntries().isEmpty)
        #expect(await h.coordinator.state(of: id) == .disconnected)
    }

    @Test("a step that fails again stays visible with its new outcome")
    func explicitRetryThatFailsStaysVisible() async throws {
        let (h, id, op) = try await Self.permanentlyFailedDeletion()
        h.helper.scriptRecover(.failed(.protocolError(.conflict)))

        try await h.coordinator.retryCleanup(profileID: id, includingPermanentFailures: true)

        #expect(h.helper.calls.filter { $0 == .recover(id, op) }.count == 1)
        let entries = try await h.profileStore.cleanupEntries()
        try #require(entries.count == 1)
        #expect(entries[0].steps[1].status == .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue))
        let expected = CleanupSummary(scope: .profileDeletion, retryable: false, failures: [.helper(.conflict)])
        #expect(await h.coordinator.state(of: id) == .cleanupPending(expected))
    }

    @Test("the explicit retry is refused while the manifest is in recovery")
    func explicitRetryRefusedInManifestRecovery() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a])
        let manifest = h.paths.baseDirectory
            .appendingPathComponent("ProfileStore", isDirectory: true)
            .appendingPathComponent("cleanup-manifest.json")
        try Data("{not a manifest".utf8).write(to: manifest)
        let store = ProfileStore(paths: h.paths)
        try await store.load()
        let coordinator = RuntimeCoordinator(profileStore: store, credentialStore: h.credentialStore, helper: h.helper)

        await #expect(throws: RuntimeError.cleanupUnavailable(.manifestRecovery)) {
            try await coordinator.retryCleanup(profileID: a.id, includingPermanentFailures: true)
        }
        #expect(h.helper.calls.isEmpty)
    }
}
