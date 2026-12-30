import CredentialStore
import CredentialStoreTestSupport
import Foundation
import LocalChecks
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

// The acceptance suite's own instruments. They share nothing with the unit
// suite's support files, so a wrong assumption baked into one cannot make both
// suites agree. Neutral names and example hosts only.

enum AccFixtures {
    /// Distinct per slot, so a leak names the path it came from.
    static let sentinels = [
        "acc-sentinel-login-71c0",
        "acc-sentinel-cert-2d95",
        "acc-sentinel-key-e4a8",
    ]

    static func profile(_ name: String = "Profile A", backend: VPNBackend = .openConnect) throws -> VPNProfile {
        try VPNProfile(displayName: name, backend: backend, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)])
    }

    static func temporaryPaths() -> ProfileStorePaths {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("zeovpnbar-acceptance-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return ProfileStorePaths(baseDirectory: base)
    }

    /// Writes profiles (and optionally lease intents) through a separate store
    /// instance, as a previous app run would have left them on disk.
    static func seed(_ paths: ProfileStorePaths, profiles: [VPNProfile], intents: [(ProfileID, OperationReference)] = []) async throws {
        let store = ProfileStore(paths: paths)
        try await store.load()
        for profile in profiles { try await store.upsert(profile) }
        for (profileID, operation) in intents {
            try await store.recordLeaseIntent(profileID: profileID, operation: operation)
        }
    }

    /// The store's owned directory under a base (mirrors ProfileStorePaths).
    static func storeDirectory(_ paths: ProfileStorePaths) -> URL {
        paths.baseDirectory.appendingPathComponent("ProfileStore", isDirectory: true)
    }

    static func newOperation() -> OperationReference {
        OperationReference(uuid: UUID())!
    }
}

/// Records every helper lease call. Each reply is scripted per operation; the
/// default fails every call as unavailable so an unscripted test can never
/// observe a lease as released.
final class AccHelper: HelperLeaseService, @unchecked Sendable {
    enum Call: Equatable, Sendable {
        case create(ProfileID)
        case remove(ProfileID)
        case recover(ProfileID)
    }

    private let lock = NSLock()
    private var log: [Call] = []
    private var createsSucceed = false
    private var recoverHold: (@Sendable () async -> Void)?
    private var releaseReply: LeaseReleaseOutcome = .failed(.unavailable)

    init(createsSucceed: Bool = false, releaseReply: LeaseReleaseOutcome = .failed(.unavailable)) {
        self.createsSucceed = createsSucceed
        self.releaseReply = releaseReply
    }

    var calls: [Call] { lock.withLock { log } }

    func setReleaseReply(_ reply: LeaseReleaseOutcome) {
        lock.withLock { releaseReply = reply }
    }

    func count(_ call: Call) -> Int {
        calls.filter { $0 == call }.count
    }

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        let succeed = lock.withLock {
            log.append(.create(profileID))
            return createsSucceed
        }
        guard succeed else { return .failed(.unavailable) }
        let capability = try! LeaseCapability(copying: [UInt8](repeating: 0xA7, count: LeaseCapability.byteCount))
        return .created(leaseID: LeaseID(), capability: capability)
    }

    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome {
        lock.withLock {
            log.append(.remove(profileID))
            return releaseReply
        }
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        let (reply, hold) = lock.withLock {
            log.append(.recover(profileID))
            defer { recoverHold = nil }
            return (releaseReply, recoverHold)
        }
        await hold?()
        return reply
    }

    /// The next recover waits for this before it answers with the reply of now.
    func holdNextRecover(_ hold: @escaping @Sendable () async -> Void) {
        lock.withLock { recoverHold = hold }
    }
}

/// An engine that declares the three PRD slots and only moves when a test
/// drives it. It records which slots held a value when started, never the
/// values themselves.
final class AccEngine: EngineAdapter, @unchecked Sendable {
    static let slots = ["login-password", "certificate-passphrase", "private-key-passphrase"]
        .map { CredentialSlotID(rawValue: $0)! }

    let backend: VPNBackend
    /// Slots declared with a forbidden persistence policy.
    let forbidden: Set<CredentialSlotID>
    private let lock = NSLock()
    private var sessions: [AttemptID: AccSession] = [:]

    init(backend: VPNBackend = .openConnect, forbidden: Set<CredentialSlotID> = []) {
        self.backend = backend
        self.forbidden = forbidden
    }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        zip(Self.slots, [(CredentialSlotKind.password, "Password"), (.passphrase, "Certificate"), (.passphrase, "Key")]).map { slot, shape in
            try! CredentialSlotDescriptor(id: slot, kind: shape.0, persistencePolicy: forbidden.contains(slot) ? .forbidden : .allowed, label: shape.1)
        }
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        .ready
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let session = AccSession()
        lock.withLock { sessions[attemptID] = session }
        return session
    }

    func session(_ attemptID: AttemptID) -> AccSession? {
        lock.withLock { sessions[attemptID] }
    }

    func drive(_ kind: EngineEventKind, _ attemptID: AttemptID) {
        session(attemptID)?.continuation.yield(EngineEvent(attemptID: attemptID, kind: kind))
    }
}

final class AccSession: EngineSession, @unchecked Sendable {
    let events: AsyncStream<EngineEvent>
    let continuation: AsyncStream<EngineEvent>.Continuation
    private let lock = NSLock()
    private var started: Set<CredentialSlotID>?

    init() {
        (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    var startedSlots: Set<CredentialSlotID>? { lock.withLock { started } }

    func start(credentials: borrowing AttemptCredentials) async {
        let slots = credentials.slots
        lock.withLock { started = slots }
    }

    /// Answers every prompt as stale; the response is dropped, which wipes it.
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        _ = consume response
        return .stalePrompt
    }

    func cancelChallenge(promptID: ChallengePromptID) async {}

    func stop() async {
        continuation.finish()
    }
}

/// A helper status source with a settable observation that records every
/// action it is asked to perform.
final class AccStatusSource: HelperStatusSource, @unchecked Sendable {
    static let ready = HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: 0))

    private let lock = NSLock()
    private var current: HelperObservation
    private var log: [String] = []

    init(_ observation: HelperObservation = AccStatusSource.ready) {
        current = observation
    }

    var actions: [String] { lock.withLock { log } }

    func set(_ observation: HelperObservation) {
        lock.withLock { current = observation }
    }

    func observe() async -> HelperObservation {
        lock.withLock {
            log.append("observe")
            return current
        }
    }

    func register() async -> HelperRegistrationResult {
        lock.withLock { log.append("register") }
        return .submitted
    }

    @MainActor func openSystemSettings() {
        lock.withLock { log.append("settings") }
    }
}

/// Moves `text` through the production entry point into a secret.
func accSecret(_ text: String) -> SecretBytes {
    var entry = text
    switch SecretEntry.take(&entry) {
    case .some(let secret):
        precondition(entry.isEmpty)
        return secret
    case .none:
        preconditionFailure("fixture secret over the entry cap")
    }
}

/// An app model over temporary files and injected doubles. `production` swaps
/// in nothing but what the test names, starting from `AppComposition.make`.
@MainActor
struct AccRig {
    let paths: ProfileStorePaths
    let backend: InMemoryCredentialBackend
    let helper: AccHelper
    let engine: AccEngine
    let status: AccStatusSource
    let dependencies: AppDependencies
    let model: AppModel

    static func make(
        paths: ProfileStorePaths = AccFixtures.temporaryPaths(),
        backend: InMemoryCredentialBackend = InMemoryCredentialBackend(),
        helper: AccHelper = AccHelper(createsSucceed: true, releaseReply: .removed),
        engine: AccEngine = AccEngine(),
        adapters: EngineAdapterRegistry? = nil,
        credentialStore: CredentialStore? = nil,
        status: AccStatusSource = AccStatusSource()
    ) -> AccRig {
        let dependencies = AppDependencies(
            profileStore: ProfileStore(paths: paths),
            credentialStore: credentialStore ?? CredentialStore(backend: backend),
            helperLeaseService: helper,
            helperStatusSource: status,
            adapters: adapters ?? EngineAdapterRegistry(adapters: [engine]),
            clock: ContinuousClock(),
            timeouts: .default,
            // No test here saves a check, so none runs.
            checks: { ChecksModel(store: CheckStore(paths: paths), runner: CheckRunner()) }
        )
        return AccRig(paths: paths, backend: backend, helper: helper, engine: engine, status: status, dependencies: dependencies, model: AppModel(dependencies: dependencies).ignoringUnresponsiveHelper())
    }

    func state(_ id: ProfileID) -> ProfileRuntimeState? {
        model.runtimeStates[id]
    }

    func wait(_ id: ProfileID, _ match: (ProfileRuntimeState) -> Bool) async -> Bool {
        await accEventually { state(id).map(match) ?? false }
    }

    /// The same files, Keychain double, helper, engine, and status source
    /// under a new model: an app relaunch. Not started.
    func relaunched() -> AccRig {
        AccRig.make(paths: paths, backend: backend, helper: helper, engine: engine, status: status)
    }

    /// Submits one typed secret for the current prompt and waits for it.
    func type(_ text: String, into slot: CredentialSlotID, of id: ProfileID, remember: Bool) async {
        let result = await model.answer(id, slot: slot, secret: accSecret(text), remember: remember)
        precondition(result.refusal != .promptNoLongerActive, "no prompt for the slot")
    }

    /// Connects through the model and answers every prompt with the fixture
    /// sentinels, remembering the slots in `remember`. Returns the attempt.
    func connectAnswering(_ id: ProfileID, remember: Set<CredentialSlotID> = []) async -> AttemptID? {
        await model.connect(id)
        guard await wait(id, { $0.accPromptSlots != nil }), let attemptID = state(id)?.attemptID else { return nil }
        while let slot = state(id)?.accPromptSlots?.first {
            let index = AccEngine.slots.firstIndex(of: slot)!
            await type(AccFixtures.sentinels[index], into: slot, of: id, remember: remember.contains(slot))
            _ = await accEventually { state(id)?.accPromptSlots?.first != slot }
        }
        return attemptID
    }

    /// Drives the engine to connected for the attempt.
    func signIn(_ id: ProfileID, _ attemptID: AttemptID) async -> Bool {
        guard await accEventually(.seconds(30), { engine.session(attemptID)?.startedSlots != nil }) else { return false }
        engine.drive(.authenticated, attemptID)
        engine.drive(.connected, attemptID)
        return await wait(id) { state in
            switch state {
            case .connected(attemptID), .connectedWithPersistenceWarning(attemptID, _): return true
            default: return false
            }
        }
    }
}

extension InMemoryCredentialBackend {
    /// Recorded calls that read, write, or delete an item; existence checks
    /// (the model's state queries) are excluded.
    var secretOperations: [Operation] {
        operations.filter { if case .exists = $0 { return false } else { return true } }
    }
}

/// Bounded main-actor poll.
@MainActor
func accEventually(_ timeout: Duration = .seconds(30), _ condition: () -> Bool) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while clock.now < deadline {
        if condition() { return true }
        try? await Task.sleep(for: .milliseconds(5))
    }
    return condition()
}

/// Everything `dump` prints for a value, recursively.
func accDeepDump(_ value: Any) -> String {
    var out = ""
    dump(value, to: &out, maxDepth: .max, maxItems: .max)
    return out
}

extension ProfileRuntimeState {
    var accPromptSlots: [CredentialSlotID]? {
        if case .waitingForAuthentication(_, .credentials(let slots)) = self { return slots }
        return nil
    }
}
