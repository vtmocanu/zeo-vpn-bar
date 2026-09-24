import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// PRD journey "Forget credentials or delete a profile" (the runtime advances
/// the manifest; restart resumes instead of orphaning secrets) and brief D6.
@Suite("Acceptance: deletion and restart cleanup", .timeLimit(.minutes(1)))
struct CleanupAcceptanceTests {
    private static func ref(_ op: OperationID) -> OperationReference {
        OperationReference(rawValue: op.rawValue)!
    }

    private static func entry(_ entries: [CleanupEntry], _ id: ProfileID) -> CleanupEntry? {
        entries.first { $0.profileID == id }
    }

    private static func profilesFileMentions(_ world: Acceptance.World, _ id: ProfileID) throws -> Bool {
        let data = try Data(contentsOf: world.storeDirectory.appendingPathComponent("profiles.json"))
        return data.range(of: Data(id.rawValue.utf8)) != nil
    }

    @Test("deleting a connected profile stops it, releases the lease, purges its items, and removes the entry")
    func deleteConnectedProfile() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedA, Acceptance.idA, Acceptance.certificatePassphrase)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (_, session) = try await world.connectFully(Acceptance.idA)

        try await world.coordinator.deleteProfile(id: Acceptance.idA)

        #expect(session?.stopCount == 1)
        #expect(world.helper.calls(for: Acceptance.idA).contains { if case .remove = $0 { return true } else { return false } })
        #expect(world.helper.liveLeases.isEmpty)
        #expect(world.stored(Acceptance.idA) == nil)
        #expect(world.stored(Acceptance.idA, Acceptance.certificatePassphrase) == nil)
        #expect(world.stored(Acceptance.idB) == Acceptance.savedB)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(try await world.store.profile(id: Acceptance.idA) == nil)
        #expect(!(try Self.profilesFileMentions(world, Acceptance.idA)))
    }

    @Test("the manifest on disk holds the tombstone and pending recover step while cleanup is in flight")
    func manifestIsAdvancedOnDisk() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        let op = try #require(world.helper.createdOperations.first)
        let parked = Acceptance.Latch()
        world.helper.scriptRemove(.fail(.unavailable))
        world.helper.scriptRecover(.parked(parked, then: .removed))

        let deleting = Task { try await world.coordinator.deleteProfile(id: Acceptance.idA) }
        #expect(await Acceptance.eventually { parked.arrived == 1 })

        let disk = try await world.diskStore()
        let entry = try #require(Self.entry(try await disk.cleanupEntries(), Acceptance.idA))
        #expect(entry.steps.contains(.helperLeaseRecover(operation: Self.ref(op), status: .pending)))
        #expect(entry.steps.contains { if case .credentialSweep(slot: nil, _) = $0 { return true } else { return false } })
        #expect(try await disk.profile(id: Acceptance.idA) == nil)

        parked.open()
        try await deleting.value
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(try await world.diskStore().cleanupEntries().isEmpty)
    }

    @Test("a failed credential delete and a helper conflict are recorded per step with their codes and retryability")
    func stepFailuresAreRecordedIndependently() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        let op = try #require(world.helper.createdOperations.first)
        world.helper.scriptRemove(.fail(.unavailable))
        world.helper.scriptRecover(.fail(.protocolError(.conflict)))
        world.backend.setDeleteFailure(-25308)

        _ = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }

        let entry = try #require(Self.entry(try await world.store.cleanupEntries(), Acceptance.idA))
        #expect(entry.steps.contains(.credentialSweep(slot: nil, status: .failed(retryable: true, code: -25308))))
        #expect(entry.steps.contains(.helperLeaseRecover(
            operation: Self.ref(op),
            status: .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue)
        )))
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)

        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .profileDeletion)
        #expect(!summary.retryable)
        #expect(summary.failures.contains(.credential(status: -25308)))
        #expect(summary.failures.contains(.helper(.conflict)))
    }

    @Test("helper unavailable during cleanup: credential steps still complete; an explicit retry finishes the entry")
    func helperUnavailableDuringCleanup() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        let op = try #require(world.helper.createdOperations.first)
        world.helper.scriptRemove(.fail(.unavailable))
        world.helper.scriptRecover(.fail(.unavailable))

        _ = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }

        let entry = try #require(Self.entry(try await world.store.cleanupEntries(), Acceptance.idA))
        #expect(entry.steps.contains(.credentialSweep(slot: nil, status: .completed)))
        #expect(entry.steps.contains(.helperLeaseRecover(
            operation: Self.ref(op),
            status: .failed(retryable: true, code: CleanupFailureCode.unavailable.rawValue)
        )))
        #expect(world.stored(Acceptance.idA) == nil)
        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.retryable)
        #expect(summary.failures == [.helper(.unavailable)])

        try await world.coordinator.retryCleanup(profileID: Acceptance.idA)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(world.helper.calls.filter { $0 == .recover(Acceptance.idA, op) }.count == 2)
    }

    @Test("restart resumes a failed-retryable step, not only pending ones, and orphans no secret")
    func restartResumesFailedRetryableStep() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        world.backend.setDeleteFailure(-25308)
        _ = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }
        world.backend.setDeleteFailure(nil)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
        // Fixture precondition: the failed step is not "pending", so a resume
        // driven by pendingCleanups() alone would skip it.
        #expect(try await world.store.pendingCleanups().isEmpty)
        #expect(try await world.store.cleanupEntries().count == 1)

        let next = try await world.restarted()
        try await next.coordinator.resumeCleanup()

        #expect(next.backend.itemCount == 0)
        #expect(try await next.store.cleanupEntries().isEmpty)
        #expect(try await next.diskStore().cleanupEntries().isEmpty)
    }

    @Test("restart finishes an entry whose steps all completed before the crash")
    func restartFinishesAllCompletedEntry() async throws {
        let world = try await Acceptance.World.make()
        try await world.store.deleteProfile(id: Acceptance.idA, cleanupSteps: [.credentialSweep(slot: nil, status: .completed)])

        let next = try await world.restarted()
        try await next.coordinator.resumeCleanup()

        #expect(try await next.store.cleanupEntries().isEmpty)
        #expect(next.helper.calls.isEmpty)
    }

    @Test("restart recovers a tombstoned profile's lease intent through its recover step")
    func restartRecoversTombstonedIntent() async throws {
        let world = try await Acceptance.World.make()
        let op = OperationID()
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))
        try await world.store.deleteProfile(id: Acceptance.idA, cleanupSteps: [
            .credentialSweep(slot: nil, status: .pending),
            .helperLeaseRecover(operation: Self.ref(op), status: .pending),
        ])

        let next = try await world.restarted()
        try await next.coordinator.resumeCleanup()

        #expect(next.helper.calls.contains(.recover(Acceptance.idA, op)))
        #expect(try await next.store.cleanupEntries().isEmpty)
        #expect(try await next.store.leaseIntents().isEmpty)
    }

    @Test("a non-retryable step survives resume untouched and stays visible as cleanup pending")
    func nonRetryableStepStaysPending() async throws {
        let world = try await Acceptance.World.make()
        let op = OperationID()
        let steps: [CleanupStep] = [
            .helperLeaseRecover(operation: Self.ref(op), status: .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue)),
        ]
        try await world.store.deleteProfile(id: Acceptance.idA, cleanupSteps: steps)

        let next = try await world.restarted()
        _ = await Acceptance.runtimeError { try await next.coordinator.resumeCleanup() }

        #expect(!next.helper.calls.contains(.recover(Acceptance.idA, op)))
        #expect(try await next.store.cleanupEntries() == [CleanupEntry(profileID: Acceptance.idA, steps: steps)])
        let summary = try #require(await next.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .profileDeletion)
        #expect(!summary.retryable)
    }

    @Test("a corrupt manifest refuses delete, resume, and retry with a typed error and leaves its bytes unchanged")
    func manifestRecoveryRefusesCleanup() async throws {
        let corrupt = Data("{\"schemaVersion\": 2, \"entries\": [".utf8)
        let world = try await Acceptance.World.make(beforeLoad: { directory in
            try corrupt.write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count
        #expect(await world.store.manifestState == .recovery)

        let resume = await Acceptance.runtimeError { try await world.coordinator.resumeCleanup() }
        let delete = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }
        let retry = await Acceptance.runtimeError { try await world.coordinator.retryCleanup(profileID: Acceptance.idA) }

        #expect(resume == .runtime(.cleanupUnavailable(.manifestRecovery)))
        #expect(delete == .runtime(.cleanupUnavailable(.manifestRecovery)))
        #expect(retry == .runtime(.cleanupUnavailable(.manifestRecovery)))
        #expect(try Data(contentsOf: world.manifestFile) == corrupt)
        #expect(world.backend.operations.count == seeded)
        #expect(world.helper.calls.isEmpty)
        #expect(try await world.store.profile(id: Acceptance.idA) != nil)
    }

    @Test("deleteProfile reuses an existing entry (crash after tombstone, before catalog removal)")
    func deleteReusesExistingEntry() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let profilesFile = world.storeDirectory.appendingPathComponent("profiles.json")
        let catalogWithA = try Data(contentsOf: profilesFile)
        let orphanOp = OperationID()
        let disk = try await world.diskStore()
        try await disk.deleteProfile(id: Acceptance.idA, cleanupSteps: [
            .credentialSweep(slot: nil, status: .pending),
            .helperLeaseRecover(operation: Self.ref(orphanOp), status: .pending),
        ])
        // Put the catalog back: the tombstone is durable, the catalog removal is not.
        try catalogWithA.write(to: profilesFile)

        let next = try await world.restarted()
        try await next.coordinator.deleteProfile(id: Acceptance.idA)

        #expect(next.helper.calls.contains(.recover(Acceptance.idA, orphanOp)))
        #expect(next.stored(Acceptance.idA) == nil)
        #expect(try await next.store.cleanupEntries().isEmpty)
        #expect(!(try Self.profilesFileMentions(next, Acceptance.idA)))
    }

    @Test("deleting an unknown profile is profileNotFound and records nothing")
    func deleteUnknownProfile() async throws {
        let world = try await Acceptance.World.make()
        let result = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: ProfileID()) }
        #expect(result == .runtime(.profileNotFound))
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(world.writes().isEmpty)
    }
}
