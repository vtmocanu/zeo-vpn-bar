import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

private func createdOperations(_ calls: [ScriptedHelperLeaseService.Call]) -> [OperationID] {
    calls.compactMap { call in
        if case .create(_, let operation) = call { return operation }
        return nil
    }
}

private func isRemove(_ call: ScriptedHelperLeaseService.Call) -> Bool {
    if case .remove = call { return true }
    return false
}

@Test
func notFoundOnRemoveFallsBackToRecover() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    let operation = try #require(createdOperations(h.helper.calls).first)

    h.helper.scriptRemove(.failed(.protocolError(.notFound)))
    await h.coordinator.disconnect(profileID: a.id)

    #expect(h.helper.calls.last == .recover(a.id, operation))
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
}

@Test
func aLostCreateReplyIsRecoveredThenRetriedWithANewOperationID() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    h.helper.scriptCreate(.appliedReplyLost)
    let (_, _) = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)

    let operations = createdOperations(h.helper.calls)
    #expect(operations.count == 2)
    #expect(operations[0] != operations[1])
    #expect(h.helper.calls == [
        .create(a.id, operations[0]),
        .recover(a.id, operations[0]),
        .create(a.id, operations[1]),
    ])
    #expect(try await h.intents() == [operations[1].rawValue])
}

@Test
func twoLostCreateRepliesFailAsHelperDenied() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.helper.scriptCreate(.appliedReplyLost, .appliedReplyLost)

    try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.helperDenied(.helper(.unavailable))))
    #expect(h.helper.applied.isEmpty)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
    #expect(h.adapter.sessions.isEmpty)
}

@Test
func aRefusedCreateFailsAsHelperDeniedWithoutAnEngine() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.helper.scriptCreate(.failed(.protocolError(.quiescing)))

    try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.helperDenied(.helper(.protocolError(.quiescing)))))
    #expect(h.adapter.sessions.isEmpty)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
}

@Test
func cancelDuringCreateRemovesTheLeaseAsSoonAsTheReplyArrives() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let gate = AsyncGate()
    h.helper.scriptCreate(.gated(gate))

    let connecting = Task { try await h.coordinator.connect(profileID: a.id) }
    #expect(await eventually { gate.arrivedCount == 1 })
    await h.coordinator.disconnect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))
    #expect(!h.helper.calls.contains(where: isRemove))

    gate.open()
    _ = try await connecting.value
    #expect(await eventually { h.helper.calls.contains(where: isRemove) })
    #expect(await eventually { (try? await h.profileStore.leaseIntents().isEmpty) == true })
    #expect(h.helper.applied.isEmpty)
    #expect(h.adapter.sessions.isEmpty)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))
}

@Test
func quiescingOnReleaseIsRetryableCleanupPending() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    let operation = try #require(createdOperations(h.helper.calls).first)

    h.helper.scriptRemove(.failed(.protocolError(.quiescing)))
    await h.coordinator.disconnect(profileID: a.id)
    let expected = CleanupSummary(scope: .leaseRelease, retryable: true, failures: [.helper(.quiescing)])
    #expect(await h.coordinator.state(of: a.id) == .cleanupPending(expected))
    #expect(try await h.intents() == [operation.rawValue])

    // An explicit retry recovers by operation ID; nothing retried on its own.
    try await h.coordinator.retryCleanup(profileID: a.id)
    #expect(h.helper.calls.last == .recover(a.id, operation))
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
}

@Test
func conflictOnReleaseIsNonRetryableCleanupPending() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)

    h.helper.scriptRemove(.failed(.protocolError(.conflict)))
    await h.coordinator.disconnect(profileID: a.id)
    let expected = CleanupSummary(scope: .leaseRelease, retryable: false, failures: [.helper(.conflict)])
    #expect(await h.coordinator.state(of: a.id) == .cleanupPending(expected))
    #expect(try await h.profileStore.leaseIntents().count == 1)
}

@Test
func anUnrecordableIntentFailsTheAttemptWithoutCallingTheHelper() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    // Fill the ledger to its bound so the write-ahead record is refused.
    for _ in 0..<128 {
        let operation = try #require(OperationID().reference)
        try await h.profileStore.recordLeaseIntent(profileID: a.id, operation: operation)
    }

    try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.helperDenied(.leaseIntentNotRecorded)))
    #expect(h.helper.calls.isEmpty)
}

/// Auditor B1: the create operation ID is durable before the create is sent,
/// so a lease applied by a create whose reply never arrived is recovered by the
/// next app run.
@Test
func aLeaseFromACrashedCreateIsRecoveredAtStartup() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let hang = AsyncGate()
    h.helper.scriptCreate(.appliedThenHang(hang))

    let abandoned = Task { try await h.coordinator.connect(profileID: a.id) }
    #expect(await eventually { hang.arrivedCount == 1 })
    let operation = try #require(createdOperations(h.helper.calls).first)
    #expect(h.helper.applied[operation] != nil)

    // "Crash": a new coordinator over the same store paths, helper, and Keychain.
    let next = try await h.restarted()
    try await next.coordinator.resumeCleanup()

    #expect(next.helper.calls.contains(.recover(a.id, operation)))
    #expect(next.helper.applied[operation] == nil)
    #expect(try await next.profileStore.leaseIntents().isEmpty)

    abandoned.cancel()
    hang.open()
    _ = try? await abandoned.value
}

private extension OperationID {
    var reference: OperationReference? { OperationReference(rawValue: rawValue) }
}
