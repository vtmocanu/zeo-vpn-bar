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

@Test(.timeLimit(.minutes(1)))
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

@Test(.timeLimit(.minutes(1)))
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

@Test(.timeLimit(.minutes(1)))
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

@Test(.timeLimit(.minutes(1)))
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

@Test(.timeLimit(.minutes(1)))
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

/// D8: a connect timeout while the create is unanswered treats it as a lost
/// reply and recovers the operation at once.
@Test(.timeLimit(.minutes(1)))
func aConnectTimeoutDuringCreateRecoversTheOperation() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let gate = AsyncGate()
    h.helper.scriptCreate(.gated(gate))

    let connecting = Task { try await h.coordinator.connect(profileID: a.id) }
    #expect(await eventually { gate.arrivedCount == 1 && h.clock.pendingSleepers == 1 })
    let operation = try #require(createdOperations(h.helper.calls).first)

    h.clock.advance(by: RuntimeTimeouts.default.connect)
    #expect(await h.awaitState(a.id) { $0 == .failed(.timedOut(.connecting)) })
    #expect(h.helper.calls.contains(.recover(a.id, operation)))

    gate.open()
    _ = try await connecting.value
    #expect(await eventually { (try? await h.profileStore.leaseIntents().isEmpty) == true })
}

/// W8: a create the helper never answers must not pin its operation ID for
/// the life of the process; an explicit retry recovers it by ID.
@Test(.timeLimit(.minutes(1)))
func aHungCreateCanBeRecoveredByExplicitRetryAfterCancel() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let gate = AsyncGate()
    h.helper.scriptCreate(.gated(gate))

    let connecting = Task { try await h.coordinator.connect(profileID: a.id) }
    #expect(await eventually { gate.arrivedCount == 1 })
    let operation = try #require(createdOperations(h.helper.calls).first)
    await h.coordinator.disconnect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))

    try await h.coordinator.retryCleanup(profileID: a.id)
    #expect(h.helper.calls.contains(.recover(a.id, operation)))
    #expect(try await h.profileStore.leaseIntents().isEmpty)

    gate.open()
    _ = try await connecting.value
}

@Test(.timeLimit(.minutes(1)))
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

@Test(.timeLimit(.minutes(1)))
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

@Test(.timeLimit(.minutes(1)))
func anUnrecordableIntentFailsTheAttemptWithoutCallingTheHelper() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    // Fill the shared ledger with another profile's intents so A's
    // write-ahead record is refused (A has none of its own to recover).
    for _ in 0..<128 {
        let operation = try #require(OperationID().reference)
        try await h.profileStore.recordLeaseIntent(profileID: b.id, operation: operation)
    }

    try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.helperDenied(.leaseIntentNotRecorded)))
    #expect(h.helper.calls.isEmpty)
}

/// PRD :330: one profile whose leases cannot be cleaned up must not exhaust
/// the shared ledger and deny another profile.
@Test(.timeLimit(.minutes(1)), arguments: [HelperFailure.unavailable, .protocolError(.quiescing)])
func aProfileWhoseCleanupKeepsFailingCannotStarveAnother(failure: HelperFailure) async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.helper.failAlways(a.id, with: failure)

    let owed = CleanupSummary(scope: .leaseRelease, retryable: true, failures: [.helper(CleanupFailureCode(failure))])
    for _ in 0..<130 {
        try await h.coordinator.connect(profileID: a.id)
        #expect(await h.coordinator.state(of: a.id) == .cleanupPending(owed))
    }
    let intentsA = try await h.profileStore.leaseIntents().filter { $0.profileID == a.id }
    #expect(intentsA.count <= 2)

    let (attemptB, _) = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)
    #expect(await h.coordinator.state(of: b.id) == .connected(attemptB))

    // Once the helper recovers, A's next connect clears its debt first.
    h.helper.failAlways(a.id, with: nil)
    let attemptA = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .connecting(attemptA))
    #expect(try await h.profileStore.leaseIntents().filter { $0.profileID == a.id }.count == 1)
}

/// Auditor B1: the create operation ID is durable before the create is sent,
/// so a lease applied by a create whose reply never arrived is recovered by the
/// next app run.
@Test(.timeLimit(.minutes(1)))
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
