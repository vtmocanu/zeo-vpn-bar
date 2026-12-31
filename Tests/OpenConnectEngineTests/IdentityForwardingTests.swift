import Foundation
import OpenConnectRunnerTestSupport
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine
@testable import VPNRuntime

@Suite("OpenConnect adapter: bounded client identity forwarding", .serialized, .timeLimit(.minutes(1)))
struct IdentityForwardingTests {
    @Test func aValidatedEncryptedCopyAndPassphraseReachOnlyTheEngineStart() async throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-identity-forward-\(UUID())")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: base) }
        let source = base.appendingPathComponent("source.p12")
        try ImportedIdentityFixture.bytes.write(to: source)
        let paths = ProfileStorePaths(baseDirectory: base)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let passphrase = SecretBytes(copying: Array("fixture-pass".utf8))
        let identity = try await store.importClientIdentity(from: source, passphrase: passphrase).id
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: identity)
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
        try await store.upsert(profile)
        let service = EngineRecorder()
        // Encrypted test fixture bytes, never a decrypted key or passphrase.
        await service.expectIdentity(Array(try Data(contentsOf: paths.identityFile(identity))))
        let fixture = try DriverFixture.shared.get()
        let attempt = AttemptID()
        let lease = EngineLeaseHandle(profileID: profile.id, leaseID: LeaseID(), attemptID: attempt,
            capability: try LeaseCapability(copying: Array(repeating: 0x5a, count: 32)), service: service)
        let adapter = OpenConnectAdapter(profileStore: store, paths: paths, launcher: fixture.scripted)
        #expect(adapter.credentialSlots(for: profile).map(\.id) == [OpenConnectAdapter.loginPassword, OpenConnectAdapter.certificatePassphrase])
        let session = adapter.makeSession(profile: profile, attemptID: attempt, lease: lease)
        let secrets = AttemptSecrets()
        secrets.store(SecretBytes(copying: Array("fixture-password".utf8)), for: OpenConnectAdapter.loginPassword)
        secrets.store(SecretBytes(copying: Array("fixture-pass".utf8)), for: OpenConnectAdapter.certificatePassphrase)
        let credentials = AttemptCredentials(box: secrets, binding: CredentialBinding(profile: profile))
        await session.start(credentials: credentials)
        #expect(await service.starts == 1)
        #expect(await service.identityMatches)
        secrets.wipe()
        #expect(secrets.slots.isEmpty)
        await session.stop()
    }
}
