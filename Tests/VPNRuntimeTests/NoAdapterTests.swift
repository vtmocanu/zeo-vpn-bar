import Testing
import VPNCore
import VPNRuntime

@Test(.timeLimit(.minutes(1)))
func withNoAdapterConnectReportsBackendNotInstalledBeforeAnyCredentialStoreOrHelperCall() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], installFake: false)
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let operationsBefore = h.backend.operations

    await #expect(throws: RuntimeError.backendNotInstalled(.openConnect)) {
        try await h.coordinator.connect(profileID: a.id)
    }
    #expect(h.backend.operations == operationsBefore)
    #expect(h.helper.calls.isEmpty)
    #expect(try await h.profileStore.leaseIntents().isEmpty)
    #expect(try await h.coordinator.credentialSlots(profileID: a.id).isEmpty)
    #expect(try await h.coordinator.availability(profileID: a.id) == .backendNotInstalled(.openConnect))
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
    #expect(EngineAdapterRegistry.none.adapter(for: .openVPN) == nil)
}

@Test(.timeLimit(.minutes(1)))
func theFakeDeclaresTheThreeFixedSlots() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a])
    let slots = try await h.coordinator.credentialSlots(profileID: a.id)
    #expect(slots.map(\.id.rawValue) == ["login-password", "certificate-passphrase", "private-key-passphrase"])
    #expect(slots.allSatisfy { $0.persistencePolicy == .allowed })
    #expect(try await h.coordinator.availability(profileID: a.id) == .available)
}
