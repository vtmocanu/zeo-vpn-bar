import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// A start that names the version of the profile it is meant for (PRD #118).
@Suite("Start of an expected version")
struct ExpectedSettingsTests {
    @Test(.timeLimit(.minutes(1)))
    func anEditBeforeTheStartIsRefusedWithoutAnAttempt() async throws {
        let approved = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [approved])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: approved.id, slot: login)
        let operationsBefore = h.backend.operations
        try await h.profileStore.upsert(
            try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA, host: "other.example.com")
        )
        await #expect(throws: RuntimeError.settingsChanged) {
            try await h.coordinator.connect(profileID: approved.id, expecting: approved)
        }
        #expect(h.backend.operations == operationsBefore)
        #expect(h.helper.calls.isEmpty)
        #expect(await h.coordinator.state(of: approved.id) == .disconnected)
    }

    @Test(.timeLimit(.minutes(1)))
    func anotherNameIsStillTheExpectedVersion() async throws {
        let approved = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [approved])
        try await h.profileStore.upsert(approved.renamed(to: "New name"))
        let attempt = AttemptID()
        #expect(try await h.coordinator.connect(profileID: approved.id, attemptID: attempt, expecting: approved) == attempt)
        await h.coordinator.disconnect(profileID: approved.id)
    }

    /// The whole profile is compared, so a field that is no server or pin
    /// counts too.
    @Test
    func everySettingCounts() throws {
        func profile(name: String = "Work VPN", policy: ProfileExtensionEnvelope? = nil) throws -> VPNProfile {
            try VPNProfile(id: RuntimeFixtures.idA, displayName: name, backend: .openConnect,
                           endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], networkPolicyExtension: policy)
        }
        let policy = try ProfileExtensionEnvelope(schemaVersion: 1, payload: Data([1]))
        #expect(try profile().hasSameSettings(as: profile(name: "Lab")))
        #expect(try !profile().hasSameSettings(as: profile(policy: policy)))
        #expect(try !profile(policy: policy).hasSameSettings(as: profile()))
    }
}
