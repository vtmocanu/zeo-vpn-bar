import CredentialStore
import Testing
import VPNCore
@testable import VPNRuntime

/// T3 at the runtime: once deletion has set the gate, connect, submit, and
/// Keychain retry are refused with the typed deletion error. Each case drives
/// a `ProfileRuntime` directly, so no coordinator or store check stands in.
private func makeRuntime(_ h: RuntimeHarness, _ id: ProfileID) -> ProfileRuntime {
    ProfileRuntime(
        profileID: id,
        dependencies: RuntimeDependencies(
            profileStore: h.profileStore,
            credentialStore: h.credentialStore,
            helper: h.helper,
            clock: h.clock,
            timeouts: .default,
            observer: nil
        )
    )
}

@Test(.timeLimit(.minutes(1)))
func theDeletionGateRefusesConnectOnAnIdleProfile() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let runtime = makeRuntime(h, a.id)

    await runtime.beginDeletion()
    await #expect(throws: RuntimeError.profileDeletionInProgress) {
        try await runtime.connect(profile: a, adapter: h.adapter, signIn: h.adapter.plainSignIn(a), promptingFor: [])
    }
    #expect(h.helper.calls.isEmpty)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
    #expect(h.adapter.sessions.isEmpty)
}

@Test(.timeLimit(.minutes(1)))
func theDeletionGateRefusesSubmitForTheEndedAttempt() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    let runtime = makeRuntime(h, a.id)
    let attempt = try await runtime.connect(profile: a, adapter: h.adapter, signIn: h.adapter.plainSignIn(a), promptingFor: [login])

    await runtime.beginDeletion()
    await #expect(throws: RuntimeError.profileDeletionInProgress) {
        try await runtime.submitCredential(
            attemptID: attempt,
            slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.secretA),
            remember: true
        )
    }
    #expect(try await h.credentialStore.currentState(profileID: a.id, slotID: login, binding: h.binding(a.id)) == .absent)
}

@Test(.timeLimit(.minutes(1)))
func theDeletionGateRefusesKeychainRetryForTheEndedAttempt() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.backend.setReadLocked(true)
    let runtime = makeRuntime(h, a.id)
    let attempt = try await runtime.connect(profile: a, adapter: h.adapter, signIn: h.adapter.plainSignIn(a), promptingFor: [])
    #expect(await runtime.state == .waitingForCredentialAccess(attempt))

    await runtime.beginDeletion()
    h.backend.setReadLocked(false)
    await #expect(throws: RuntimeError.profileDeletionInProgress) {
        try await runtime.retryCredentialAccess(attemptID: attempt)
    }
    #expect(h.helper.calls.isEmpty)
}
