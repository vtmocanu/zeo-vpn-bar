import CredentialStore
import Foundation
import PrivilegedIPC
import os
import Testing
import VPNCore
import VPNRuntime
@testable import ProfileStore

private func onlyEntry(_ h: RuntimeHarness) async throws -> CleanupEntry {
    let entries = try await h.profileStore.cleanupEntries()
    try #require(entries.count == 1)
    return entries[0]
}

@Test(.timeLimit(.minutes(1)))
func deletingAConnectedProfileAdvancesTheManifestToCompletion() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    let (attemptB, _) = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)
    let operationA = try #require(try await h.profileStore.leaseIntents().first { $0.profileID == a.id }).operation

    // The owned release fails, so the lease becomes a recover step.
    h.helper.scriptRemove(.failed(.unavailable))
    try await h.coordinator.deleteProfile(id: a.id)

    let operationID = try #require(OperationID(rawValue: operationA.rawValue))
    let callsForA = h.helper.calls.filter { call in
        switch call {
        case .remove(let id, _), .recover(let id, _): return id == a.id
        case .create: return false
        }
    }
    try #require(callsForA.count == 2)
    if case .remove = callsForA[0] {} else { Issue.record("expected the owned release first") }
    #expect(callsForA[1] == .recover(a.id, operationID))
    #expect(h.backend.storedAccounts == ["\(b.id.rawValue):\(login.rawValue)"])
    #expect(try await h.profileStore.cleanupEntries().isEmpty)
    #expect(try await h.profileStore.profiles().map(\.id) == [b.id])
    #expect(try await h.profileStore.leaseIntents().map(\.profileID) == [b.id])
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
    #expect(await h.coordinator.state(of: b.id) == .connected(attemptB))
}

@Test(.timeLimit(.minutes(1)))
func deletionRecordsSweepAndRecoverStepsForEveryOutstandingIntent() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    let operation = try #require(try await h.profileStore.leaseIntents().first).operation

    h.helper.scriptRemove(.failed(.unavailable))
    h.helper.scriptRecover(.failed(.protocolError(.internalFailure)))
    h.backend.setDeleteFailure(-25308)
    try await h.coordinator.deleteProfile(id: a.id)

    let entry = try await onlyEntry(h)
    #expect(entry.steps == [
        .credentialSweep(slot: nil, status: .failed(retryable: true, code: -25308)),
        .helperLeaseRecover(
            operation: operation,
            status: .failed(retryable: true, code: CleanupFailureCode.internalFailure.rawValue)
        ),
    ])
    let expected = CleanupSummary(
        scope: .profileDeletion,
        retryable: true,
        failures: [.credential(status: -25308), .helper(.internalFailure)]
    )
    #expect(await h.coordinator.state(of: a.id) == .cleanupPending(expected))
    // The tombstoned profile's intent stays recoverable until its step completes.
    #expect(try await h.profileStore.leaseIntents().map(\.operation) == [operation])

    h.backend.setDeleteFailure(nil)
    try await h.coordinator.retryCleanup(profileID: a.id)
    #expect(try await h.profileStore.cleanupEntries().isEmpty)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
    #expect(h.backend.itemCount == 0)
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
}

@Test(.timeLimit(.minutes(1)))
func aHelperConflictDuringCleanupIsNonRetryable() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)

    h.helper.scriptRemove(.failed(.unavailable))
    h.helper.scriptRecover(.failed(.protocolError(.conflict)))
    try await h.coordinator.deleteProfile(id: a.id)

    let entry = try await onlyEntry(h)
    #expect(entry.steps[0] == .credentialSweep(slot: nil, status: .completed))
    #expect(entry.steps[1].status == .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue))
    #expect(h.backend.itemCount == 0)
    let expected = CleanupSummary(scope: .profileDeletion, retryable: false, failures: [.helper(.conflict)])
    #expect(await h.coordinator.state(of: a.id) == .cleanupPending(expected))

    // A non-retryable step is not retried; it stays visible until the user acts.
    let callsBefore = h.helper.calls
    try await h.coordinator.retryCleanup(profileID: a.id)
    #expect(h.helper.calls == callsBefore)
    #expect(await h.coordinator.state(of: a.id) == .cleanupPending(expected))
}

/// Auditor B2 fixture: a retryable failure is resumed after a restart.
@Test(.timeLimit(.minutes(1)))
func restartResumesARetryableFailedStep() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    h.backend.setDeleteFailure(-25308)
    try await h.coordinator.deleteProfile(id: a.id)
    #expect(h.backend.itemCount == 1)
    #expect(try await h.profileStore.pendingCleanups().isEmpty)
    #expect(try await h.profileStore.cleanupEntries().count == 1)

    h.backend.setDeleteFailure(nil)
    let next = try await h.restarted()
    try await next.coordinator.resumeCleanup()
    #expect(next.backend.itemCount == 0)
    #expect(try await next.profileStore.cleanupEntries().isEmpty)
}

/// W9: an intent of a tombstoned profile that its entry's steps do not list
/// is recovered at startup rather than skipped by both paths.
@Test(.timeLimit(.minutes(1)))
func restartRecoversAStrayIntentOfATombstonedProfile() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let stray = OperationID()
    try await h.profileStore.recordLeaseIntent(
        profileID: a.id,
        operation: try #require(OperationReference(rawValue: stray.rawValue))
    )
    try await h.profileStore.deleteProfile(id: a.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
    // Keep the entry alive across the resume so the profile stays tombstoned.
    h.backend.setDeleteFailure(-25308)

    let next = try await h.restarted()
    try await next.coordinator.resumeCleanup()
    #expect(next.helper.calls.contains(.recover(a.id, stray)))
    #expect(try await next.profileStore.leaseIntents().isEmpty)
    #expect(try await next.profileStore.cleanupEntries().count == 1)
}

@Test(.timeLimit(.minutes(1)))
func restartFinishesAnEntryWhoseStepsAllCompleted() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.profileStore.deleteProfile(id: a.id, cleanupSteps: [.credentialSweep(slot: nil, status: .completed)])

    let next = try await h.restarted()
    try await next.coordinator.resumeCleanup()
    #expect(try await next.profileStore.cleanupEntries().isEmpty)
    #expect(next.backend.operations.isEmpty)
}

@Test(.timeLimit(.minutes(1)))
func aCorruptManifestRefusesCleanupWithoutTouchingIt() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let corrupt = Data("{not a manifest".utf8)
    try corrupt.write(to: h.paths.manifestFile)

    let next = try await h.restarted()
    #expect(await next.profileStore.manifestState == .recovery)
    await #expect(throws: RuntimeError.cleanupUnavailable(.manifestRecovery)) {
        try await next.coordinator.deleteProfile(id: a.id)
    }
    await #expect(throws: RuntimeError.cleanupUnavailable(.manifestRecovery)) {
        try await next.coordinator.resumeCleanup()
    }
    await #expect(throws: RuntimeError.cleanupUnavailable(.manifestRecovery)) {
        try await next.coordinator.retryCleanup(profileID: a.id)
    }
    #expect(try Data(contentsOf: h.paths.manifestFile) == corrupt)
    #expect(next.backend.itemCount == 1)
    #expect(try await next.profileStore.profiles().map(\.id) == [a.id])
}

/// Fails exactly one write, the Nth after it is armed.
private final class WriteFault: @unchecked Sendable {
    private let lock = NSLock()
    private var remaining: Int?

    func arm(failingWrite n: Int) {
        lock.withLock { remaining = n }
    }

    func check() throws {
        let fail: Bool = lock.withLock {
            guard let count = remaining else { return false }
            if count == 1 {
                remaining = nil
                return true
            }
            remaining = count - 1
            return false
        }
        if fail { throw ProfileStoreError.ioFailure(code: -1) }
    }
}

@Test(.timeLimit(.minutes(1)))
func aCatalogWriteFailureDuringDeleteProceedsFromTheRecordedEntry() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let fault = WriteFault()
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login]) { paths in
        ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .beforeRename { try fault.check() }
        }))
    }
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    // deleteProfile writes the manifest (1) then the catalog (2, fails).
    fault.arm(failingWrite: 2)
    try await h.coordinator.deleteProfile(id: a.id)

    #expect(h.backend.itemCount == 0)
    #expect(try await h.profileStore.cleanupEntries().isEmpty)
    #expect(try await h.profileStore.profiles().isEmpty)
    let reloaded = try await h.restarted()
    #expect(try await reloaded.profileStore.profiles().isEmpty)
}

/// The record's write can fail before its file is in place, which refuses the
/// deletion, or after, which carries it out.
@Test("a deletion reported as failed is not carried out by the next start", .timeLimit(.minutes(1)), arguments: [false, true])
func aRefusedDeletionStaysRefusedAfterARestart(isInPlace: Bool) async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let fault = WriteFault()
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login]) { paths in
        ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == (isInPlace ? .afterRename : .beforeRename) { try fault.check() }
        }))
    }
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    fault.arm(failingWrite: 1)
    var refused = false
    do { try await h.coordinator.deleteProfile(id: a.id) } catch { refused = true }
    #expect(refused == !isInPlace)
    #expect(try await h.profileStore.profiles().map(\.id) == (refused ? [a.id] : []))

    let next = try await h.restarted()
    try await next.coordinator.resumeCleanup()
    #expect(try await next.profileStore.profiles().map(\.id) == (refused ? [a.id] : []))
    #expect(next.backend.itemCount == (refused ? 1 : 0))
}

@Test("a deletion whose record is not durable removes nothing until it is", .timeLimit(.minutes(1)))
func anUnconfirmedDeletionRemovesNothing() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let failing = OSAllocatedUnfairLock(initialState: false)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login]) { paths in
        ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .directorySync, failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        }))
    }
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    failing.withLock { $0 = true }
    await #expect(throws: RuntimeError.profileStore(.savedNotSynced)) { try await h.coordinator.deleteProfile(id: a.id) }
    await #expect(throws: RuntimeError.profileStore(.savedNotSynced)) { try await h.coordinator.retryCleanup(profileID: a.id) }
    #expect(h.backend.itemCount == 1)
    #expect(try await h.profileStore.cleanupEntries().map(\.profileID) == [a.id])
    // The next run of the app has to confirm the record as well.
    let next = ProfileStore(paths: h.paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
        if phase == .directorySync { throw ProfileStoreError.ioFailure(code: EIO) }
    }))
    try await next.load()
    await #expect(throws: ProfileStoreError.savedNotSynced) { try await next.syncCleanupRecords() }

    failing.withLock { $0 = false }
    try await h.coordinator.retryCleanup(profileID: a.id)
    #expect(h.backend.itemCount == 0)
    #expect(try await h.restarted().profileStore.profiles().isEmpty)
    #expect(try await h.profileStore.cleanupEntries().isEmpty)
}

@Test("a deletion that cannot be confirmed does not keep another profile's left-over lease from being released", .timeLimit(.minutes(1)))
func anUnconfirmedDeletionDoesNotHoldUpOtherLeases() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let failing = OSAllocatedUnfairLock(initialState: false)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login]) { paths in
        ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .directorySync, failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        }))
    }
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let stray = OperationID()
    try await h.profileStore.recordLeaseIntent(profileID: b.id, operation: #require(OperationReference(rawValue: stray.rawValue)))
    failing.withLock { $0 = true }
    await #expect(throws: RuntimeError.profileStore(.savedNotSynced)) { try await h.coordinator.deleteProfile(id: a.id) }
    #expect(!h.helper.calls.contains(.recover(b.id, stray)))
    await #expect(throws: RuntimeError.profileStore(.savedNotSynced)) { try await h.coordinator.resumeCleanup() }
    #expect(h.helper.calls.contains(.recover(b.id, stray)))
    #expect(h.backend.itemCount == 1)
}

@Test("while it cannot be read whether a deletion was recorded, nothing is removed and nothing connects", .timeLimit(.minutes(1)))
func anUnknownDeletionRemovesNothing() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let hidden = OSAllocatedUnfairLock<String?>(initialState: nil)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login]) { paths in
        ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            guard phase == .afterRename, let path = hidden.withLock({ $0 }) else { return }
            try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: path)
            throw ProfileStoreError.ioFailure(code: EIO)
        }))
    }
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let path = h.paths.manifestFile.path
    hidden.withLock { $0 = path }
    await #expect(throws: RuntimeError.profileStore(.writeOutcomeUnknown)) { try await h.coordinator.deleteProfile(id: a.id) }
    hidden.withLock { $0 = nil }
    await #expect(throws: RuntimeError.self) { try await h.coordinator.connect(profileID: a.id) }
    #expect(h.backend.itemCount == 1)

    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
    try await h.coordinator.resumeCleanup()
    #expect(h.backend.itemCount == 0)
    #expect(try await h.profileStore.profiles().isEmpty)
}

/// W1: a deletion that cannot be recorded is abandoned; the attempt it ended
/// must still publish its final state so the profile can connect again.
@Test(.timeLimit(.minutes(1)))
func anAbandonedDeletionLeavesTheProfileConnectable() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let fault = WriteFault()
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login]) { paths in
        ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(failureHook: { phase in
            if phase == .beforeRename { try fault.check() }
        }))
    }
    let first = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .waitingForAuthentication(first, .credentials([login])))

    // The first write after arming is deleteProfile's manifest write.
    fault.arm(failingWrite: 1)
    await #expect(throws: RuntimeError.profileStore(.ioFailure(code: -1))) {
        try await h.coordinator.deleteProfile(id: a.id)
    }
    #expect(try await h.profileStore.cleanupEntries().isEmpty)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))
    #expect(h.recorder.states(for: a.id).last == .failed(.userCancelled))

    let second = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .waitingForAuthentication(second, .credentials([login])))
}

@Test(.timeLimit(.minutes(1)))
func deletingOneProfileLeavesTheOtherUntouched() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    let (attemptA, _) = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    try await h.saveCredential(RuntimeFixtures.secretB, profileID: b.id, slot: login)
    let attemptB = try await h.coordinator.connect(profileID: b.id)

    try await h.coordinator.deleteProfile(id: b.id)
    #expect(await h.coordinator.state(of: a.id) == .connected(attemptA))
    #expect(h.backend.storedAccounts == ["\(a.id.rawValue):\(login.rawValue)"])
    #expect(try await h.profileStore.leaseIntents().map(\.profileID) == [a.id])
    #expect(!h.helper.calls.contains { call in
        if case .remove(let id, _) = call { return id == a.id }
        return false
    })
    _ = attemptB
}

@Test(.timeLimit(.minutes(1)))
func connectIsRefusedWhileADeletionIsPending() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.backend.setDeleteFailure(-25308)
    try await h.coordinator.deleteProfile(id: a.id)

    await #expect(throws: RuntimeError.profileDeletionInProgress) {
        try await h.coordinator.connect(profileID: a.id)
    }
    // Re-adding the tombstoned ID is refused by the store.
    await #expect(throws: ProfileStoreError.profileDeletionPending) {
        try await h.profileStore.upsert(a)
    }
}
