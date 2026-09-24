import CredentialStore
import Foundation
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
        lock.withLock {
            log.append(.recover(profileID))
            return releaseReply
        }
    }
}

/// An engine that declares the three PRD slots and only moves when a test
/// drives it. It records which slots held a value when started, never the
/// values themselves.
final class AccEngine: EngineAdapter, @unchecked Sendable {
    static let slots = ["login-password", "certificate-passphrase", "private-key-passphrase"]
        .map { CredentialSlotID(rawValue: $0)! }

    let backend: VPNBackend
    private let lock = NSLock()
    private var sessions: [AttemptID: AccSession] = [:]

    init(backend: VPNBackend = .openConnect) {
        self.backend = backend
    }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [
            try! CredentialSlotDescriptor(id: Self.slots[0], kind: .password, persistencePolicy: .allowed, label: "Password"),
            try! CredentialSlotDescriptor(id: Self.slots[1], kind: .passphrase, persistencePolicy: .allowed, label: "Certificate"),
            try! CredentialSlotDescriptor(id: Self.slots[2], kind: .passphrase, persistencePolicy: .allowed, label: "Key"),
        ]
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID) -> any EngineSession {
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

    func stop() async {
        continuation.finish()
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
    let dependencies: AppDependencies
    let model: AppModel

    static func make(
        paths: ProfileStorePaths = AccFixtures.temporaryPaths(),
        backend: InMemoryCredentialBackend = InMemoryCredentialBackend(),
        helper: AccHelper = AccHelper(createsSucceed: true, releaseReply: .removed),
        engine: AccEngine = AccEngine(),
        adapters: EngineAdapterRegistry? = nil,
        credentialStore: CredentialStore? = nil
    ) -> AccRig {
        let dependencies = AppDependencies(
            profileStore: ProfileStore(paths: paths),
            credentialStore: credentialStore ?? CredentialStore(backend: backend),
            helperLeaseService: helper,
            helperStatusSource: HelperNotIncludedSource(),
            adapters: adapters ?? EngineAdapterRegistry(adapters: [engine]),
            clock: ContinuousClock(),
            timeouts: .default
        )
        return AccRig(paths: paths, backend: backend, helper: helper, engine: engine, dependencies: dependencies, model: AppModel(dependencies: dependencies))
    }

    func state(_ id: ProfileID) -> ProfileRuntimeState? {
        model.runtimeStates[id]
    }

    func wait(_ id: ProfileID, _ match: (ProfileRuntimeState) -> Bool) async -> Bool {
        await accEventually { state(id).map(match) ?? false }
    }
}

/// Bounded main-actor poll.
@MainActor
func accEventually(_ timeout: Duration = .seconds(5), _ condition: () -> Bool) async -> Bool {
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
