import CredentialStore
import CredentialStoreTestSupport
import Foundation
@testable import LocalChecks
import OpenConnectEngine
import PrivilegedIPC
@testable import ProfileStore
import TestFolders
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

extension AppModel {
    /// Keeps the wall-clock unresponsive-helper rule (issue #29) out of tests
    /// that do not test it: under a loaded sanitizer run a rig can sit at
    /// `unreachableOrUntrusted` longer than the real 15 s threshold and
    /// escalate to `notResponding`. The rule's own tests set their threshold
    /// and clock explicitly.
    @discardableResult
    func ignoringUnresponsiveHelper() -> AppModel {
        helperUnresponsiveThreshold = .seconds(365 * 24 * 3600)
        return self
    }
}

// Neutral example names and hosts only: no real hosts, orgs, or secrets.
enum UIFixtures {
    static let nameA = "Profile A"
    static let nameB = "Profile B"

    /// Distinct sentinels so a leak of any one is visible.
    static let loginSentinel = "sentinel-login-4f1d"
    static let certificateSentinel = "sentinel-certificate-8b27"
    static let passphraseSentinel = "sentinel-passphrase-c3e9"

    static func profile(_ name: String, backend: VPNBackend = .openConnect) throws -> VPNProfile {
        try VPNProfile(displayName: name, backend: backend, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)])
    }

    static func makeBase() -> URL {
        let base = TestFolders.run
            .appendingPathComponent("zeovpnbar-ui-tests-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base
    }

    static func storeDirectory(_ base: URL) -> URL {
        base.appendingPathComponent("ProfileStore", isDirectory: true)
    }
}

/// A helper status source that returns a fixed observation and counts actions.
final class FixedHelperStatusSource: HelperStatusSource, @unchecked Sendable {
    private let lock = NSLock()
    private var observation: HelperObservation
    private var registrations = 0
    private var registrationResult: HelperRegistrationResult = .submitted
    private var settingsOpens = 0
    private var observations = 0

    init(_ observation: HelperObservation) {
        self.observation = observation
    }

    static let ready = HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: 0))

    func set(_ next: HelperObservation) {
        lock.withLock { observation = next }
    }

    var registerCount: Int { lock.withLock { registrations } }
    var openSettingsCount: Int { lock.withLock { settingsOpens } }
    var observeCount: Int { lock.withLock { observations } }

    private var armedHolds = 0
    private var held: [CheckedContinuation<Void, Never>] = []

    /// The next read captures the current observation, then waits for a
    /// release before replying. Each call arms one more read.
    func holdNextReply() {
        lock.withLock { armedHolds += 1 }
    }

    var heldReads: Int { lock.withLock { held.count } }
    var hasHeldRead: Bool { heldReads > 0 }

    /// Releases the oldest held read.
    func releaseOldestHeldRead() {
        let continuation = lock.withLock { held.isEmpty ? nil : held.removeFirst() }
        continuation?.resume()
    }

    /// Releases every held read and disarms holds no read has taken yet.
    func releaseHeldRead() {
        let continuations = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            defer { held = []; armedHolds = 0 }
            return held
        }
        continuations.forEach { $0.resume() }
    }

    func observe() async -> HelperObservation {
        let reply = lock.withLock { () -> HelperObservation in
            observations += 1
            return observation
        }
        // Claiming the hold and storing the continuation is one locked step,
        // so a concurrent release either finds the continuation or disarms
        // the hold before this read claims it.
        await withCheckedContinuation { continuation in
            let wait = lock.withLock { () -> Bool in
                guard armedHolds > 0 else { return false }
                armedHolds -= 1
                held.append(continuation)
                return true
            }
            if !wait { continuation.resume() }
        }
        return reply
    }

    func register() async -> HelperRegistrationResult {
        lock.withLock {
            registrations += 1
            return registrationResult
        }
    }

    func replyToRegistration(_ result: HelperRegistrationResult) {
        lock.withLock { registrationResult = result }
    }

    @MainActor func openSystemSettings() {
        lock.withLock { settingsOpens += 1 }
    }
}

/// Builds an ``AppModel`` over a temporary profile store, the in-memory
/// credential backend, the scripted helper, and the fake engine.
@MainActor
struct UIHarness {
    let base: URL
    let paths: ProfileStorePaths
    let backend: InMemoryCredentialBackend
    let credentialStore: CredentialStore
    let helper: ScriptedHelperLeaseService
    let engine: FakeEngineAdapter
    let status: FixedHelperStatusSource
    let model: AppModel

    /// Seeds `profiles`, runs `beforeLoad` against the store directory, then
    /// builds and starts the model.
    static func make(
        profiles: [VPNProfile] = [],
        policy: CredentialPersistencePolicy = .allowed,
        engine: FakeEngineAdapter? = nil,
        helperObservation: HelperObservation = FixedHelperStatusSource.ready,
        beforeLoad: ((URL) async throws -> Void)? = nil,
        openVPN: Bool = false,
        lookAtServerKey: (@Sendable (VPNEndpoint) async -> Result<ServerKeyReport, ServerKeyLookFailure>)? = nil,
        makeStore: ((ProfileStorePaths) -> ProfileStore)? = nil,
        identityValidator: any ClientIdentityValidating = SystemClientIdentityValidator(),
        attachedNetworks: @escaping @Sendable () -> [IPPrefix] = { [] },
        notifications: FakeDelivery? = nil,
        start: Bool = true
    ) async throws -> UIHarness {
        let base = UIFixtures.makeBase()
        let paths = ProfileStorePaths(baseDirectory: base)
        let seed = ProfileStore(paths: paths)
        try await seed.load()
        for profile in profiles { try await seed.upsert(profile) }
        try FileManager.default.createDirectory(at: UIFixtures.storeDirectory(base), withIntermediateDirectories: true)
        try await beforeLoad?(UIFixtures.storeDirectory(base))
        let backend = InMemoryCredentialBackend()
        let harness = build(
            base: base,
            backend: backend,
            helper: ScriptedHelperLeaseService(),
            engine: engine ?? FakeEngineAdapter(policy: policy),
            status: FixedHelperStatusSource(helperObservation),
            openVPN: openVPN,
            lookAtServerKey: lookAtServerKey,
            attachedNetworks: attachedNetworks,
            makeStore: makeStore,
            identityValidator: identityValidator,
            notifications: notifications
        )
        if start { await harness.model.start() }
        return harness
    }

    /// A new model over the same files, Keychain double, and helper: an app
    /// restart.
    func restarted(
        openVPN: Bool? = nil, identityValidator: any ClientIdentityValidating = SystemClientIdentityValidator(),
        notifications: FakeDelivery? = nil, before: @MainActor (AppModel) -> Void = { _ in }
    ) async -> UIHarness {
        let next = Self.build(
            base: base,
            backend: backend,
            helper: helper,
            engine: engine,
            status: status,
            openVPN: openVPN ?? model.importsOpenVPN,
            identityValidator: identityValidator,
            notifications: notifications
        )
        before(next.model)
        await next.model.start()
        return next
    }

    private static func build(
        base: URL,
        backend: InMemoryCredentialBackend,
        helper: ScriptedHelperLeaseService,
        engine: FakeEngineAdapter,
        status: FixedHelperStatusSource,
        openVPN: Bool,
        lookAtServerKey: (@Sendable (VPNEndpoint) async -> Result<ServerKeyReport, ServerKeyLookFailure>)? = nil,
        attachedNetworks: @escaping @Sendable () -> [IPPrefix] = { [] },
        makeStore: ((ProfileStorePaths) -> ProfileStore)? = nil,
        identityValidator: any ClientIdentityValidating = SystemClientIdentityValidator(),
        notifications: FakeDelivery? = nil
    ) -> UIHarness {
        let paths = ProfileStorePaths(baseDirectory: base)
        let credentialStore = CredentialStore(backend: backend)
        let profileStore = makeStore?(paths)
            ?? ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(), identityValidator: identityValidator)
        var dependencies = AppDependencies(
            profileStore: profileStore,
            credentialStore: credentialStore,
            helperLeaseService: helper,
            helperStatusSource: status,
            adapters: EngineAdapterRegistry(adapters: [engine]),
            clock: ContinuousClock(),
            timeouts: .default,
            checks: { ChecksModel(store: CheckStore(paths: paths), runner: CheckRunner(
                transport: SampleTransport(), tunnelSockets: { _ in SampleTunnel() }, clock: ContinuousClock()
            )) }
        )
        if openVPN { dependencies.openVPN = OpenVPNProfiles(profiles: profileStore, credentials: credentialStore, presence: OpenVPNPresence(paths: paths)) }
        dependencies.attachedNetworks = attachedNetworks
        if let lookAtServerKey { dependencies.lookAtServerKey = lookAtServerKey }
        if let notifications { dependencies.notifications = { notifications } }
        let model = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        if notifications != nil {
            // As the app does at launch.
            model.notificationSettle = {}
            model.notificationUntilShown = {}
            model.notifications.activate { [weak model] in model?.openFromNotification($0) }
        }
        return UIHarness(
            base: base,
            paths: paths,
            backend: backend,
            credentialStore: credentialStore,
            helper: helper,
            engine: engine,
            status: status,
            model: model
        )
    }

    var storeDirectory: URL { UIFixtures.storeDirectory(base) }

    /// Saves a remembered secret straight into the Keychain double.
    func saveCredential(_ text: String, profileID: ProfileID, slot: CredentialSlotID) async throws {
        let profile = try #require(try await storedProfile(profileID))
        let descriptor = try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Secret")
        try await credentialStore.save(profileID: profileID, descriptor: descriptor, binding: CredentialBinding(profile: profile),
                                       secret: SecretBytes(copying: Array(text.utf8)))
    }

    /// Also before the model has started, when its own store is not loaded yet.
    private func storedProfile(_ id: ProfileID) async throws -> VPNProfile? {
        do {
            return try await model.profileStore.profile(id: id)
        } catch ProfileStoreError.notLoaded {
            let store = ProfileStore(paths: paths)
            try await store.load()
            return try await store.profile(id: id)
        }
    }

    /// The model's mirrored state for a profile.
    func state(_ id: ProfileID) -> ProfileRuntimeState? {
        model.runtimeStates[id]
    }

    /// Waits until the model mirrors a state matching `match`.
    @discardableResult
    func awaitState(_ id: ProfileID, _ match: (ProfileRuntimeState) -> Bool) async -> Bool {
        await eventually { state(id).map(match) ?? false }
    }
}

/// Polls `condition` on the main actor until it holds or the bound passes. It
/// needs no thread of Swift's shared pool, so a test can still open its gate
/// while doubles that block hold all of them.
@MainActor
func eventually(timeout: Duration = .seconds(30), _ condition: () -> Bool) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while clock.now < deadline {
        if condition() { return true }
        await withCheckedContinuation { continuation in
            DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(5)) { continuation.resume() }
        }
    }
    return condition()
}

extension ProfileRuntimeState {
    var isPrompting: Bool {
        if case .waitingForAuthentication(_, .credentials) = self { return true }
        return false
    }

    var promptedSlots: [CredentialSlotID] {
        if case .waitingForAuthentication(_, .credentials(let slots)) = self { return slots }
        return []
    }

    var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }
}

extension AppModel {
    /// Asks for whichever attempt is current, as an up-to-date prompt does.
    func remembersByDefault(_ profileID: ProfileID, _ slot: CredentialSlotDescriptor) -> Bool {
        remembersByDefault(runtimeStates[profileID]?.attemptID ?? AttemptID(), slot)
    }

    /// Answers one slot as an up-to-date prompt in the main window does, for
    /// `attempt` or else for whichever attempt is current.
    @discardableResult
    func answer(_ profileID: ProfileID, attempt: AttemptID? = nil, slot: CredentialSlotID,
                secret: consuming SecretBytes, remember: Bool) async -> CredentialAnswerResult {
        await answerCredentialPrompt(
            profileID: profileID, attemptID: attempt ?? runtimeStates[profileID]?.attemptID ?? AttemptID(),
            displayed: Set(promptedSlots(profileID).map(\.id)),
            answers: [CredentialAnswer(slotID: slot, secret: SecretHandoff(secret), remember: remember)], maySend: { true }
        )
    }
}
