import CredentialStore
import CredentialStoreTestSupport
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine

@Suite("OpenConnect adapter: independent concurrent profiles", .serialized, .timeLimit(.minutes(1)))
struct ConcurrentProfilesTests {
    @Test func cancellingOneAuthAttemptDoesNotStopTheOtherProfileAndBothCanTunnel() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-concurrent-profiles-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let paths = ProfileStorePaths(baseDirectory: directory)
        let store = ProfileStore(paths: paths)
        try await store.load()
        func profile(_ name: String, user: String, group: String) throws -> VPNProfile {
            let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil,
                authGroup: OpenConnectAuthGroup(rawValue: group), username: VPNUsername(rawValue: user),
                serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: nil)
            return try VPNProfile(displayName: name, backend: .openConnect,
                endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
        }
        let a = try profile("Profile A", user: "fixture-a", group: "challenge-silent")
        let b = try profile("Profile B", user: "fixture-b", group: "challenge")
        try await store.upsert(a)
        try await store.upsert(b)
        let backend = InMemoryCredentialBackend()
        let credentials = CredentialStore(backend: backend)
        let descriptor = try CredentialSlotDescriptor(id: OpenConnectAdapter.loginPassword, kind: .password, persistencePolicy: .allowed, label: "Password")
        try await credentials.save(profileID: a.id, descriptor: descriptor, binding: CredentialBinding(profile: a),
                                   secret: SecretBytes(copying: Array("sentinel-profile-a".utf8)))
        try await credentials.save(profileID: b.id, descriptor: descriptor, binding: CredentialBinding(profile: b),
                                   secret: SecretBytes(copying: Array("sentinel-profile-b".utf8)))
        let fixture = try DriverFixture.shared.get()
        let adapter = OpenConnectAdapter(profileStore: store, paths: paths, launcher: fixture.scripted)
        let engine = EngineRecorder()
        let coordinator = RuntimeCoordinator(profileStore: store, credentialStore: credentials, helper: LeaseRecorder(),
            engineService: engine, adapters: EngineAdapterRegistry(adapters: [adapter]))
        let startingA = Task { try await coordinator.connect(profileID: a.id) }
        let startingB = Task { try await coordinator.connect(profileID: b.id) }
        defer { Task { await coordinator.disconnect(profileID: a.id); await coordinator.disconnect(profileID: b.id) } }
        try #require(await eventually {
            if case .waitingForAuthentication = await coordinator.state(of: a.id),
               case .waitingForAuthentication = await coordinator.state(of: b.id) { true } else { false }
        })
        guard case .waitingForAuthentication(let attemptA, .engineChallenge(let formA)) = await coordinator.state(of: a.id),
              case .waitingForAuthentication(let attemptB, .engineChallenge(let formB)) = await coordinator.state(of: b.id) else {
            Issue.record("both profiles must have independent prompts"); throw CancellationError()
        }
        #expect(attemptA != attemptB)
        async let cancellingA: Void = try coordinator.cancelChallenge(profileID: a.id, attemptID: attemptA, promptID: formA.promptID)
        var response = ChallengeResponse(promptID: formB.promptID)
        try response.setText(SecretBytes(copying: Array("fixture-code".utf8)), for: formB.fields[0].name)
        try await coordinator.submitChallengeResponse(profileID: b.id, attemptID: attemptB, promptID: formB.promptID, response: response)
        _ = try await startingB.value
        try await cancellingA
        _ = try await startingA.value
        #expect(await coordinator.state(of: a.id) == .failed(.userCancelled))
        #expect(await eventually { await coordinator.state(of: b.id) == .connected(attemptB) })
        #expect(await engine.starts == 1)
        #expect(await engine.stops == 0)
        // New A attempt while B stays connected; the shared service keys state by attempt.
        let nextA = try VPNProfile(id: a.id, displayName: a.displayName, backend: a.backend, endpoints: a.endpoints,
            backendExtension: .openConnect(OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
                username: VPNUsername(rawValue: "fixture-a"), serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: nil)))
        try await store.upsert(nextA)
        let secondA = try await coordinator.connect(profileID: a.id)
        #expect(await eventually { await coordinator.state(of: a.id) == .connected(secondA) })
        #expect(await coordinator.state(of: b.id) == .connected(attemptB))
        let detailsA = await coordinator.connectionDetails(profileID: a.id)
        let detailsB = await coordinator.connectionDetails(profileID: b.id)
        #expect(detailsA.interfaceName != detailsB.interfaceName)
        await coordinator.disconnect(profileID: a.id)
        #expect(await coordinator.state(of: b.id) == .connected(attemptB))
        await coordinator.disconnect(profileID: b.id)
        #expect(await engine.stops == 2)
    }
}
