import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime

/// An attempt uses a saved credential only for the servers and pins it was
/// saved for, and its question says why it comes and which servers it is for.
@Suite("Runtime: saved credentials and their servers", .timeLimit(.minutes(1)))
struct SavedCredentialServerTests {
    private static let a = RuntimeFixtures.idA

    private static func profile(
        _ servers: [(String, Int)] = [("vpn.example.com", 443)], pin: Character = "A",
        name: String = RuntimeFixtures.nameA, user: String? = nil
    ) throws -> VPNProfile {
        let settings = try OpenConnectSettings(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: user.flatMap { VPNUsername(rawValue: $0) },
            serverPins: [#require(ServerPin(rawValue: "pin-sha256:" + String(repeating: pin, count: 43) + "="))],
            clientIdentityID: nil)
        return try VPNProfile(
            id: a, displayName: name, backend: .openConnect,
            endpoints: servers.map { try VPNEndpoint(host: $0.0, port: $0.1) }, backendExtension: .openConnect(settings))
    }

    @Test("a changed host, port, pin or an added server asks again, and the old secret goes nowhere", arguments: 0..<4)
    func changedServerAsks(change: Int) async throws {
        let h = try await RuntimeHarness.make(profiles: [Self.profile()], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: Self.a, slot: login)
        let key = CredentialItemKey(profileID: Self.a, slotID: login)
        let changed = try [
            Self.profile([("vpn.example.net", 443)]), Self.profile([("vpn.example.com", 8443)]), Self.profile(pin: "B"),
            Self.profile([("vpn.example.com", 443), ("backup.example.com", 443)]),
        ][change]
        try await h.profileStore.upsert(changed)

        let attempt = try await h.coordinator.connect(profileID: Self.a)
        #expect(await h.coordinator.state(of: Self.a) == .waitingForAuthentication(attempt, .credentials([login])))
        #expect(await h.coordinator.connectionDetails(profileID: Self.a).credentialPrompt
            == CredentialPromptContext(endpoints: changed.endpoints, reasons: [login: .savedForOtherServer]))
        #expect(h.adapter.sessions.isEmpty)
        #expect(h.backend.storedBytes(key) == RuntimeFixtures.secretA)

        h.adapter.expect(RuntimeFixtures.replacementA, profileID: Self.a, slot: login)
        try await h.coordinator.submitCredential(
            profileID: Self.a, attemptID: attempt, slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.replacementA), remember: true)
        let session = try #require(h.adapter.session(for: attempt))
        #expect(session.receivedMatches == [login: true])
        // The old item stays until the new one has signed in.
        #expect(h.backend.storedBytes(key) == RuntimeFixtures.secretA)
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await h.awaitState(Self.a) { $0 == .connected(attempt) })
        #expect(h.backend.storedBytes(key) == RuntimeFixtures.replacementA)
        #expect(h.backend.fingerprint(key) == CredentialBinding(profile: changed).fingerprint)
    }

    @Test("a new name, user name or order of servers asks nothing")
    func otherChangesDoNotAsk() async throws {
        let h = try await RuntimeHarness.make(
            profiles: [Self.profile([("vpn.example.com", 443), ("backup.example.com", 443)])], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: Self.a, slot: login)
        try await h.profileStore.upsert(
            Self.profile([("backup.example.com", 443), ("vpn.example.com", 443)], name: "Renamed", user: "someone"))
        h.adapter.expect(RuntimeFixtures.secretA, profileID: Self.a, slot: login)
        let attempt = try await h.coordinator.connect(profileID: Self.a)
        #expect(try #require(h.adapter.session(for: attempt)).receivedMatches == [login: true])
        #expect(await h.coordinator.connectionDetails(profileID: Self.a).credentialPrompt == nil)
    }

    @Test("an item from before items named their servers is asked for once, then saved and used")
    func itemWithoutServerAsksOnce() async throws {
        let h = try await RuntimeHarness.make(profiles: [Self.profile()], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: Self.a, slot: login)
        h.backend.setFingerprint(nil, for: CredentialItemKey(profileID: Self.a, slotID: login))

        let first = try await h.coordinator.connect(profileID: Self.a)
        #expect(await h.coordinator.connectionDetails(profileID: Self.a).credentialPrompt?.reasons == [login: .savedWithoutServer])
        try await h.coordinator.submitCredential(
            profileID: Self.a, attemptID: first, slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.secretA), remember: true)
        let session = try #require(h.adapter.session(for: first))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await h.awaitState(Self.a) { $0 == .connected(first) })
        await h.coordinator.disconnect(profileID: Self.a)

        h.adapter.expect(RuntimeFixtures.secretA, profileID: Self.a, slot: login)
        let second = try await h.coordinator.connect(profileID: Self.a)
        #expect(try #require(h.adapter.session(for: second)).receivedMatches == [login: true])
    }

    /// The profile file changes under an open question: the question, the
    /// connection and the saved item all stay with the attempt's own servers.
    @Test("a profile changed while the question is open changes neither the question nor what is saved")
    func profileChangedDuringTheQuestion() async throws {
        let original = try Self.profile()
        let h = try await RuntimeHarness.make(profiles: [original], slots: [login])
        let attempt = try await h.coordinator.connect(profileID: Self.a)
        let changed = try Self.profile([("vpn.example.net", 443)])
        try await h.profileStore.upsert(changed)
        #expect(await h.coordinator.connectionDetails(profileID: Self.a).credentialPrompt
            == CredentialPromptContext(endpoints: original.endpoints, reasons: [:]))

        try await h.coordinator.submitCredential(
            profileID: Self.a, attemptID: attempt, slotID: login,
            secret: SecretBytes(copying: RuntimeFixtures.secretA), remember: true)
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await h.awaitState(Self.a) { $0 == .connected(attempt) })
        #expect(h.backend.fingerprint(CredentialItemKey(profileID: Self.a, slotID: login))
            == CredentialBinding(profile: original).fingerprint)
        await h.coordinator.disconnect(profileID: Self.a)

        _ = try await h.coordinator.connect(profileID: Self.a)
        #expect(await h.coordinator.connectionDetails(profileID: Self.a).credentialPrompt
            == CredentialPromptContext(endpoints: changed.endpoints, reasons: [login: .savedForOtherServer]))
    }
}
