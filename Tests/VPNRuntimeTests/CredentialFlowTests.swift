import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime

@Test(.timeLimit(.minutes(1)))
func lockedKeychainWaitsForAccessWithoutPromptingOrWriting() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let writesBefore = h.writeOperations()
    h.backend.setReadLocked(true)

    let attempt = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .waitingForCredentialAccess(attempt))
    #expect(h.writeOperations() == writesBefore)
    #expect(h.helper.calls.isEmpty)
    #expect(h.adapter.sessions.isEmpty)
    // No timeout while waiting for the Keychain.
    #expect(h.clock.pendingSleepers == 0)

    h.backend.setReadLocked(false)
    h.adapter.expect(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    try await h.coordinator.retryCredentialAccess(profileID: a.id, attemptID: attempt)
    let session = try #require(h.adapter.session(for: attempt))
    #expect(session.receivedMatches == [login: true])
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connected(attempt) })
    #expect(h.writeOperations() == writesBefore)
}

@Test(.timeLimit(.minutes(1)))
func cancellingWhileLockedIsUserCancelled() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.backend.setReadLocked(true)

    let attempt = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .waitingForCredentialAccess(attempt))
    await h.coordinator.disconnect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))
    #expect(h.helper.calls.isEmpty)
    #expect(h.backend.itemCount == 1)
}

@Test(.timeLimit(.minutes(1)))
func persistenceFailureAfterSuccessShowsAWarningAndKeepsTheOldValue() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    let attempt = try await h.coordinator.connect(profileID: a.id, promptingFor: [login])
    try await h.coordinator.submitCredential(
        profileID: a.id,
        attemptID: attempt,
        slotID: login,
        secret: SecretBytes(copying: RuntimeFixtures.replacementA),
        remember: true
    )
    let session = try #require(h.adapter.session(for: attempt))
    h.backend.setWriteFailure(-25308)
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connectedWithPersistenceWarning(attempt, slots: [login]) })
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))

    h.backend.setWriteFailure(nil)
    try await h.coordinator.retryCredentialPersistence(profileID: a.id, attemptID: attempt)
    #expect(await h.coordinator.state(of: a.id) == .connected(attempt))
    #expect(try await h.savedValueEquals(RuntimeFixtures.replacementA, profileID: a.id, slot: login))
}

@Test(.timeLimit(.minutes(1)))
func disconnectWithAPersistenceWarningDiscardsTheCandidate() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    let attempt = try await h.coordinator.connect(profileID: a.id, promptingFor: [login])
    try await h.coordinator.submitCredential(
        profileID: a.id,
        attemptID: attempt,
        slotID: login,
        secret: SecretBytes(copying: RuntimeFixtures.replacementA),
        remember: true
    )
    let session = try #require(h.adapter.session(for: attempt))
    h.backend.setWriteFailure(-25308)
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connectedWithPersistenceWarning(attempt, slots: [login]) })

    await h.coordinator.disconnect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
    #expect(try await h.credentialStore.currentState(profileID: a.id, slotID: login) == .saved)
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))
}

@Test(.timeLimit(.minutes(1)))
func rejectionEndsTheAttemptAndTheNextAttemptsReplacementCommitsOnItsOwnSuccess() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    let first = try await h.coordinator.connect(profileID: a.id)
    try #require(h.adapter.session(for: first)).emit(.authenticationRejected)
    #expect(await h.awaitState(a.id) { $0 == .failed(.authenticationRejected) })
    // Rejection never deletes or overwrites the saved item.
    #expect(!h.writeOperations().contains { if case .delete = $0 { return true } else { return false } })
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))

    let second = try await h.coordinator.connect(profileID: a.id, promptingFor: [login])
    #expect(await h.coordinator.state(of: a.id) == .waitingForAuthentication(second, .credentials([login])))
    try await h.coordinator.submitCredential(
        profileID: a.id,
        attemptID: second,
        slotID: login,
        secret: SecretBytes(copying: RuntimeFixtures.replacementA),
        remember: true
    )
    let session = try #require(h.adapter.session(for: second))
    // Still the old value until this attempt authenticates.
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connected(second) })
    #expect(try await h.savedValueEquals(RuntimeFixtures.replacementA, profileID: a.id, slot: login))
}

@Test(.timeLimit(.minutes(1)))
func memoryOnlyEntryIsNeverPersisted() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a])
    h.adapter.expect(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    let attempt = try await h.coordinator.connect(profileID: a.id)
    let all = [login, FakeEngineAdapter.certificatePassphrase, FakeEngineAdapter.privateKeyPassphrase]
    #expect(await h.coordinator.state(of: a.id) == .waitingForAuthentication(attempt, .credentials(all)))
    for slot in all {
        try await h.coordinator.submitCredential(
            profileID: a.id,
            attemptID: attempt,
            slotID: slot,
            secret: SecretBytes(copying: slot == login ? RuntimeFixtures.secretA : RuntimeFixtures.secretB),
            remember: false
        )
    }
    let session = try #require(h.adapter.session(for: attempt))
    #expect(session.receivedMatches[login] == true)
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connected(attempt) })
    #expect(h.backend.itemCount == 0)
    #expect(h.writeOperations().isEmpty)
}

@Test(.timeLimit(.minutes(1)))
func submitIsRefusedForAnUnpromptedSlotOrWrongPhase() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let attempt = try await h.coordinator.connect(profileID: a.id)

    await #expect(throws: RuntimeError.invalidPhase) {
        try await h.coordinator.submitCredential(
            profileID: a.id,
            attemptID: attempt,
            slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.replacementA),
            remember: true
        )
    }
    #expect(try await h.credentialStore.currentState(profileID: a.id, slotID: login) == .saved)
}

/// W7: two concurrent remembered submits for one slot must not leave the
/// attempt with no candidate; exactly one submitted value is committed.
///
/// Probabilistic control: whether the second submit reaches its staging await
/// before the first resumes depends on scheduling, so one iteration catches a
/// regression most but not all of the time (reviewer: red 19 of 20 folded).
/// It repeats the race to make a miss unlikely; the acceptance suite's race
/// test is the binding control.
@Test(.timeLimit(.minutes(1)))
func concurrentRememberedSubmitsForOneSlotStillCommitAValue() async throws {
    for _ in 0..<20 {
        try await rememberedSubmitRace()
    }
}

private func rememberedSubmitRace() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    let attempt = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .waitingForAuthentication(attempt, .credentials([login])))

    let submits = [RuntimeFixtures.secretA, RuntimeFixtures.replacementA].map { bytes in
        Task {
            try await h.coordinator.submitCredential(
                profileID: a.id,
                attemptID: attempt,
                slotID: login,
                secret: SecretBytes(copying: bytes),
                remember: true
            )
        }
    }
    var succeeded = 0
    for submit in submits {
        if (try? await submit.value) != nil { succeeded += 1 }
    }
    #expect(succeeded == 1)

    let session = try #require(h.adapter.session(for: attempt))
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connected(attempt) })
    let savedA = try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let savedReplacement = try await h.savedValueEquals(RuntimeFixtures.replacementA, profileID: a.id, slot: login)
    #expect(savedA != savedReplacement)
}
