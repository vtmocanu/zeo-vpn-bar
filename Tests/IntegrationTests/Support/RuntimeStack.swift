import CredentialStore
import CredentialStoreTestSupport
import Foundation
import HelperClient
import VPNCore
import VPNRuntime
@testable import ProfileStore

// Neutral example identities and hosts only: no real hosts, orgs, or secrets.
enum IntegrationFixtures {
    static let idA = ProfileID(rawValue: "aaaaaaaa-3333-4333-8333-333333333333")!
    static let idB = ProfileID(rawValue: "bbbbbbbb-4444-4444-8444-444444444444")!

    /// Per-profile credential sentinels, distinct so a cross-profile leak shows.
    static let secretA: [UInt8] = Array("sentinel-integration-secret-a-61e3".utf8)
    static let secretB: [UInt8] = Array("sentinel-integration-secret-b-f28d".utf8)

    static func profile(_ id: ProfileID, name: String) throws -> VPNProfile {
        try VPNProfile(id: id, displayName: name, backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)])
    }
}

/// The app-side runtime wired to a real `PrivilegedHelperClient`, which talks
/// to the production router and a real lease coordinator in `sandbox`.
struct RuntimeStack {
    let sandbox: HelperSandbox
    let base: URL
    let profileStore: ProfileStore
    let backend: InMemoryCredentialBackend
    let credentialStore: CredentialStore
    let client: PrivilegedHelperClient
    let engine: IntegrationEngine
    let coordinator: RuntimeCoordinator

    /// Two saved profiles, A and B, each with a remembered login secret.
    ///
    /// `corruptManifest` plants an undecodable cleanup manifest before the
    /// first load, so the store opens with its manifest in recovery.
    static func make(sandbox: HelperSandbox? = nil, corruptManifest: Bool = false) async throws -> RuntimeStack {
        let sandbox = try sandbox ?? HelperSandbox()
        let base = URL(fileURLWithPath: sandbox.base).appendingPathComponent("app", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        let paths = ProfileStorePaths(baseDirectory: base)
        if corruptManifest {
            try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
            try Data("{not a manifest".utf8).write(to: paths.manifestFile)
        }
        let profileStore = ProfileStore(paths: paths)
        try await profileStore.load()
        try await profileStore.upsert(IntegrationFixtures.profile(IntegrationFixtures.idA, name: "Profile A"))
        try await profileStore.upsert(IntegrationFixtures.profile(IntegrationFixtures.idB, name: "Profile B"))

        let backend = InMemoryCredentialBackend()
        let credentialStore = CredentialStore(backend: backend)
        let engine = IntegrationEngine()
        for (id, secret) in [(IntegrationFixtures.idA, IntegrationFixtures.secretA), (IntegrationFixtures.idB, IntegrationFixtures.secretB)] {
            let profile = try IntegrationFixtures.profile(id, name: "Profile A")
            let descriptor = try CredentialSlotDescriptor(id: IntegrationEngine.login, kind: .password, persistencePolicy: .allowed, label: "Password")
            try await credentialStore.save(profileID: id, descriptor: descriptor, binding: CredentialBinding(profile: profile),
                                           secret: SecretBytes(copying: secret))
            engine.expect(secret, for: id)
        }

        let client = try sandbox.client()
        try await client.negotiate()
        let coordinator = RuntimeCoordinator(
            profileStore: profileStore,
            credentialStore: credentialStore,
            helper: client,
            adapters: EngineAdapterRegistry(adapters: [engine])
        )
        return RuntimeStack(
            sandbox: sandbox,
            base: base,
            profileStore: profileStore,
            backend: backend,
            credentialStore: credentialStore,
            client: client,
            engine: engine,
            coordinator: coordinator
        )
    }

    /// Connects `profileID` and drives its engine to connected.
    func connectToConnected(_ profileID: ProfileID) async throws -> AttemptID {
        let attemptID = try await coordinator.connect(profileID: profileID)
        let engine = self.engine
        guard await eventually({ engine.session(attemptID)?.secretMatched != nil }),
              let session = engine.session(attemptID)
        else { throw IntegrationError.engineNeverStarted }
        session.emit(.authenticated)
        session.emit(.connected)
        let coordinator = self.coordinator
        guard await eventually({ await coordinator.state(of: profileID) == .connected(attemptID) }) else {
            throw IntegrationError.neverConnected(await coordinator.state(of: profileID))
        }
        return attemptID
    }
}

enum IntegrationError: Error {
    case engineNeverStarted
    case unexpectedResult
    case neverConnected(ProfileRuntimeState)
}
