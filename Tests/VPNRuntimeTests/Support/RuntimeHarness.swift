import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

// Neutral example identities and hosts only: no real hosts, orgs, or secrets.
enum RuntimeFixtures {
    static let idA = ProfileID(rawValue: "aaaaaaaa-1111-4111-8111-111111111111")!
    static let idB = ProfileID(rawValue: "bbbbbbbb-2222-4222-8222-222222222222")!

    static let nameA = "Profile A"
    static let nameB = "Profile B"

    /// Per-profile secret sentinels. Distinct so a cross-profile leak is visible.
    static let secretA: [UInt8] = Array("sentinel-secret-profile-a-7d41".utf8)
    static let secretB: [UInt8] = Array("sentinel-secret-profile-b-93c2".utf8)
    static let replacementA: [UInt8] = Array("sentinel-replacement-a-5e08".utf8)

    static func profile(_ id: ProfileID, name: String, host: String = "vpn.example.com") throws -> VPNProfile {
        try VPNProfile(
            id: id,
            displayName: name,
            backend: .openConnect,
            endpoints: [VPNEndpoint(host: host, port: 443)]
        )
    }

    static func makeBase() -> URL {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("vpnruntime-tests-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base
    }
}

/// Records every state and end report the coordinator emits, in order.
final class StateRecorder: @unchecked Sendable {
    struct End: Equatable, Sendable {
        let profileID: ProfileID
        let report: AttemptEndReport
        /// The profile's last state when the report arrived.
        let state: ProfileRuntimeState?
    }

    private let lock = NSLock()
    private var log: [(ProfileID, ProfileRuntimeState)] = []
    private var endLog: [End] = []

    var attemptEndObserver: RuntimeAttemptEndObserver {
        { [self] id, report in
            lock.withLock { endLog.append(End(profileID: id, report: report, state: log.last { $0.0 == id }?.1)) }
        }
    }

    var ends: [End] {
        lock.withLock { endLog }
    }

    var observer: RuntimeStateObserver {
        { [self] id, state in lock.withLock { log.append((id, state)) } }
    }

    var all: [(ProfileID, ProfileRuntimeState)] {
        lock.withLock { log }
    }

    func states(for id: ProfileID) -> [ProfileRuntimeState] {
        lock.withLock { log.filter { $0.0 == id }.map(\.1) }
    }
}

/// Wires a coordinator over a temp-dir ProfileStore, the in-memory credential
/// backend, the scripted helper stub, the fake engine, and a manual clock.
struct RuntimeHarness {
    let base: URL
    let paths: ProfileStorePaths
    let profileStore: ProfileStore
    let backend: InMemoryCredentialBackend
    let credentialStore: CredentialStore
    let helper: ScriptedHelperLeaseService
    let adapter: FakeEngineAdapter
    let clock: ManualClock
    let recorder: StateRecorder
    let coordinator: RuntimeCoordinator

    /// A fresh harness with `profiles` saved and the fake engine installed
    /// (unless `installFake` is false).
    ///
    /// `slots` narrows the fake's declared slots (default: all three).
    /// `storeFactory` builds the runtime's ProfileStore over the seeded paths,
    /// for tests that inject a faulting writer.
    static func make(
        profiles: [VPNProfile],
        installFake: Bool = true,
        slots: [CredentialSlotID]? = nil,
        timeouts: RuntimeTimeouts = .default,
        storeFactory: ((ProfileStorePaths) -> ProfileStore)? = nil
    ) async throws -> RuntimeHarness {
        let base = RuntimeFixtures.makeBase()
        let paths = ProfileStorePaths(baseDirectory: base)
        let seed = ProfileStore(paths: paths)
        try await seed.load()
        for profile in profiles { try await seed.upsert(profile) }
        var store = seed
        if let storeFactory {
            store = storeFactory(paths)
            try await store.load()
        }
        return make(
            base: base,
            profileStore: store,
            backend: InMemoryCredentialBackend(),
            helper: ScriptedHelperLeaseService(),
            installFake: installFake,
            slots: slots,
            timeouts: timeouts
        )
    }

    private static func make(
        base: URL,
        profileStore: ProfileStore,
        backend: InMemoryCredentialBackend,
        helper: ScriptedHelperLeaseService,
        installFake: Bool,
        slots: [CredentialSlotID]?,
        timeouts: RuntimeTimeouts
    ) -> RuntimeHarness {
        let adapter = FakeEngineAdapter(slots: slots)
        let clock = ManualClock()
        let recorder = StateRecorder()
        let credentialStore = CredentialStore(backend: backend)
        let coordinator = RuntimeCoordinator(
            profileStore: profileStore,
            credentialStore: credentialStore,
            helper: helper,
            adapters: installFake ? EngineAdapterRegistry(adapters: [adapter]) : .none,
            clock: clock,
            timeouts: timeouts,
            observer: recorder.observer,
            attemptEndObserver: recorder.attemptEndObserver
        )
        return RuntimeHarness(
            base: base,
            paths: ProfileStorePaths(baseDirectory: base),
            profileStore: profileStore,
            backend: backend,
            credentialStore: credentialStore,
            helper: helper,
            adapter: adapter,
            clock: clock,
            recorder: recorder,
            coordinator: coordinator
        )
    }

    /// Simulates an app restart: a new ProfileStore loaded from the same paths
    /// and a new coordinator. The Keychain backend and helper stub persist, like
    /// the real Keychain and the helper daemon.
    func restarted() async throws -> RuntimeHarness {
        let store = ProfileStore(paths: paths)
        try await store.load()
        return Self.make(
            base: base,
            profileStore: store,
            backend: backend,
            helper: helper,
            installFake: true,
            slots: adapter.declaredSlots,
            timeouts: .default
        )
    }

    /// The binding of the stored profile, or of a fixture once it is deleted.
    func binding(_ id: ProfileID) async throws -> CredentialBinding {
        if let profile = try await profileStore.profile(id: id) { return CredentialBinding(profile: profile) }
        return CredentialBinding(profile: try RuntimeFixtures.profile(id, name: RuntimeFixtures.nameA))
    }

    /// Saves a remembered credential directly into the fake Keychain, for the
    /// servers of the stored profile.
    func saveCredential(_ bytes: [UInt8], profileID: ProfileID, slot: CredentialSlotID) async throws {
        let descriptor = try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Secret")
        try await credentialStore.save(
            profileID: profileID, descriptor: descriptor, binding: binding(profileID), secret: SecretBytes(copying: bytes)
        )
    }

    /// Waits (real time) until the coordinator reports a state matching `match`.
    @discardableResult
    func awaitState(
        _ id: ProfileID,
        timeout: Duration = .seconds(30),
        _ match: @escaping @Sendable (ProfileRuntimeState) -> Bool
    ) async -> Bool {
        let coordinator = self.coordinator
        return await eventually(timeout: timeout) { match(await coordinator.state(of: id)) }
    }
}
