import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime

/// Connects with a prompt for the login slot and submits `secret` remembered,
/// leaving the attempt started and `pendingReplacement` staged.
private func startWithStagedReplacement(
    _ h: RuntimeHarness,
    _ id: ProfileID,
    secret: [UInt8]
) async throws -> (AttemptID, FakeEngineSession) {
    let attempt = try await h.coordinator.connect(profileID: id, promptingFor: [login])
    #expect(await h.coordinator.state(of: id) == .waitingForAuthentication(attempt, .credentials([login])))
    try await h.coordinator.submitCredential(
        profileID: id,
        attemptID: attempt,
        slotID: login,
        secret: SecretBytes(copying: secret),
        remember: true
    )
    let session = try #require(h.adapter.session(for: attempt))
    #expect(try await h.credentialStore.currentState(profileID: id, slotID: login, binding: h.binding(id)) == .pendingReplacement)
    return (attempt, session)
}

@Test(.timeLimit(.minutes(1)))
func eventsFromAnEndedAttemptAreIgnoredByTheNextAttempt() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    let (first, _) = try await startWithStagedReplacement(h, a.id, secret: RuntimeFixtures.replacementA)
    await h.coordinator.disconnect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))

    let second = try await h.coordinator.connect(profileID: a.id, promptingFor: [login])
    let writesBefore = h.writeOperations()

    // A stale submit for the ended attempt is refused.
    await #expect(throws: RuntimeError.staleAttempt) {
        try await h.coordinator.submitCredential(
            profileID: a.id,
            attemptID: first,
            slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.replacementA),
            remember: true
        )
    }

    try await h.coordinator.submitCredential(
        profileID: a.id,
        attemptID: second,
        slotID: login,
        secret: SecretBytes(copying: RuntimeFixtures.secretA),
        remember: false
    )
    let session = try #require(h.adapter.session(for: second))
    session.emitRaw(EngineEvent(attemptID: first, kind: .authenticated))
    session.emitRaw(EngineEvent(attemptID: first, kind: .exited(status: 9)))
    await settle()

    #expect(await h.coordinator.state(of: a.id) == .connecting(second))
    #expect(h.writeOperations() == writesBefore)
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))
}

@Test(.timeLimit(.minutes(1)))
func phaseInvalidEventsAreIgnored() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let attempt = try await h.coordinator.connect(profileID: a.id)
    let session = try #require(h.adapter.session(for: attempt))

    // `connected` before `authenticated` is out of phase.
    session.emit(.connected)
    await settle()
    #expect(await h.coordinator.state(of: a.id) == .connecting(attempt))

    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connected(attempt) })

    // Challenge and rejection after connecting are out of phase.
    session.emit(.authenticationChallenge(GatewayAuthFormFixture.challenge))
    session.emit(.authenticationRejected)
    await settle()
    #expect(await h.coordinator.state(of: a.id) == .connected(attempt))
}

/// T1: an authentication success delivered after cancel but before the
/// candidate is discarded must not commit it.
@Test(.timeLimit(.minutes(1)))
func successAfterCancelBeforeDiscardDoesNotCommit() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let gate = AsyncGate()
    h.adapter.gateStops(gate)

    let (_, session) = try await startWithStagedReplacement(h, a.id, secret: RuntimeFixtures.replacementA)
    let cancelling = Task { await h.coordinator.disconnect(profileID: a.id) }
    // The teardown is parked in stop(), before the discard.
    #expect(await eventually { gate.arrivedCount == 1 })
    session.emit(.authenticated)
    await settle()
    gate.open()
    await cancelling.value

    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))
    #expect(!h.writeOperations().contains { if case .update = $0 { return true } else { return false } })
}

/// T2: after cancel the staged candidate is discarded and the saved state shows.
@Test(.timeLimit(.minutes(1)))
func cancelDiscardsTheStagedCandidate() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)

    _ = try await startWithStagedReplacement(h, a.id, secret: RuntimeFixtures.replacementA)
    await h.coordinator.disconnect(profileID: a.id)

    #expect(try await h.credentialStore.currentState(profileID: a.id, slotID: login, binding: h.binding(a.id)) == .saved)
    #expect(try await h.savedValueEquals(RuntimeFixtures.secretA, profileID: a.id, slot: login))
}

/// Deleting during authentication, then a late success from the fake, leaves
/// no credential behind and finishes the cleanup entry. This end-to-end case is
/// held by the ended-attempt check (deletion ends the attempt first), not by
/// the deletion gate; `DeletionGateTests` pins the gate itself (T3).
@Test(.timeLimit(.minutes(1)))
func deleteDuringAuthenticationThenLateSuccessLeavesNothing() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    let gate = AsyncGate()
    h.adapter.gateStops(gate)

    let (attempt, session) = try await startWithStagedReplacement(h, a.id, secret: RuntimeFixtures.replacementA)
    session.emit(.authenticationChallenge(GatewayAuthFormFixture.challenge))
    #expect(await h.awaitState(a.id) { $0 == .waitingForAuthentication(attempt, .engineChallenge(GatewayAuthFormFixture.challenge)) })

    let deleting = Task { try await h.coordinator.deleteProfile(id: a.id) }
    #expect(await eventually { gate.arrivedCount == 1 })
    session.emit(.authenticated)
    session.emit(.connected)
    await settle()
    gate.open()
    try await deleting.value

    await #expect(throws: RuntimeError.profileNotFound) {
        try await h.coordinator.connect(profileID: a.id)
    }
    #expect(h.backend.itemCount == 0)
    #expect(try await h.profileStore.cleanupEntries().isEmpty)
    #expect(!h.writeOperations().contains { if case .add = $0 { return true } else { return false } })
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
}
