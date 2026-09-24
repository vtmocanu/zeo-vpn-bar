import Foundation
import VPNCore
import VPNRuntime

/// The UI suite's test-only engine. It declares the three PRD slots and emits
/// nothing by itself: a test sends every engine event through ``send(_:to:)``.
final class FakeEngineAdapter: EngineAdapter, @unchecked Sendable {
    static let loginPassword = CredentialSlotID(rawValue: "login-password")!
    static let certificatePassphrase = CredentialSlotID(rawValue: "certificate-passphrase")!
    static let privateKeyPassphrase = CredentialSlotID(rawValue: "private-key-passphrase")!
    static let allSlots = [loginPassword, certificatePassphrase, privateKeyPassphrase]

    let backend: VPNBackend
    private let policy: CredentialPersistencePolicy
    private let lock = NSLock()
    private var sessionsByAttempt: [AttemptID: FakeEngineSession] = [:]

    init(backend: VPNBackend = .openConnect, policy: CredentialPersistencePolicy = .allowed) {
        self.backend = backend
        self.policy = policy
    }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [
            Self.descriptor(Self.loginPassword, .password, "Login password", policy),
            Self.descriptor(Self.certificatePassphrase, .passphrase, "Certificate passphrase", policy),
            Self.descriptor(Self.privateKeyPassphrase, .passphrase, "Private key passphrase", policy),
        ]
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID) -> any EngineSession {
        let session = FakeEngineSession(attemptID: attemptID)
        lock.withLock { sessionsByAttempt[attemptID] = session }
        return session
    }

    func session(_ attemptID: AttemptID) -> FakeEngineSession? {
        lock.withLock { sessionsByAttempt[attemptID] }
    }

    /// Emits one engine event for the attempt's session.
    func send(_ kind: EngineEventKind, to attemptID: AttemptID) {
        session(attemptID)?.emit(EngineEvent(attemptID: attemptID, kind: kind))
    }

    private static func descriptor(
        _ id: CredentialSlotID,
        _ kind: CredentialSlotKind,
        _ label: String,
        _ policy: CredentialPersistencePolicy
    ) -> CredentialSlotDescriptor {
        // Fixed labels that satisfy the descriptor rules.
        try! CredentialSlotDescriptor(id: id, kind: kind, persistencePolicy: policy, label: label)
    }
}

final class FakeEngineSession: EngineSession, @unchecked Sendable {
    let attemptID: AttemptID
    let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let lock = NSLock()
    private var receivedSlots: Set<CredentialSlotID> = []
    private var stops = 0

    init(attemptID: AttemptID) {
        self.attemptID = attemptID
        (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    /// The slots that held a value when the engine started.
    var startedWith: Set<CredentialSlotID> {
        lock.withLock { receivedSlots }
    }

    var stopCount: Int {
        lock.withLock { stops }
    }

    func emit(_ event: EngineEvent) {
        continuation.yield(event)
    }

    func start(credentials: borrowing AttemptCredentials) async {
        let slots = credentials.slots
        lock.withLock { receivedSlots = slots }
    }

    func stop() async {
        lock.withLock { stops += 1 }
        continuation.finish()
    }
}
