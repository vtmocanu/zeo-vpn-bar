import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// A start that names the version of the profile it is meant for (PRD #118).
@Suite("Start of an expected version")
struct ExpectedSettingsTests {
    enum Edit: CaseIterable { case server, routes }

    @Test(.timeLimit(.minutes(1)), arguments: Edit.allCases)
    func anEditBeforeTheStartIsRefusedWithoutAnAttempt(edit: Edit) async throws {
        let approved = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [approved])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: approved.id, slot: login)
        let operationsBefore = h.backend.operations
        let route = try #require(IPPrefix(rawValue: "198.51.100.0/24"))
        let edited: VPNProfile = switch edit {
        case .server: try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA, host: "other.example.com")
        case .routes: try VPNProfile(
            id: approved.id, displayName: approved.displayName, backend: approved.backend, endpoints: approved.endpoints,
            backendExtension: approved.backendExtension, networkPolicyExtension: NetworkPolicy(excludedRoutes: [route])
        )
        }
        try await h.profileStore.upsert(edited)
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

    @Test
    func everySettingCounts() throws {
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A="))
        func profile(name: String = "Work VPN", user: String = "user.a", port: Int = 443) throws -> VPNProfile {
            try VPNProfile(id: RuntimeFixtures.idA, displayName: name, backend: .openConnect,
                           endpoints: [VPNEndpoint(host: "vpn.example.com", port: port)],
                           backendExtension: .openConnect(OpenConnectSettings(
                               engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: VPNUsername(rawValue: user),
                               serverPins: [pin], clientIdentityID: nil)))
        }
        #expect(try profile().hasSameSettings(as: profile(name: "Lab")))
        #expect(try !profile().hasSameSettings(as: profile(user: "user.b")))
        #expect(try !profile().hasSameSettings(as: profile(port: 8443)))
    }
}
