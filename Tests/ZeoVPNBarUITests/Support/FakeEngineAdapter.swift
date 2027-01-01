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
    private var expected: [ProfileID: [CredentialSlotID: [UInt8]]] = [:]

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

    private var signInAnswer: EngineSignIn??

    /// From now on ``signIn(for:)`` answers this, as an engine does that has
    /// settings of its own.
    func answerSignIn(_ answer: EngineSignIn?) { lock.withLock { signInAnswer = .some(answer) } }

    func signIn(for profile: VPNProfile) async -> EngineSignIn? {
        if let answer = lock.withLock({ signInAnswer }) { return answer }
        return EngineSignIn(slots: credentialSlots(for: profile), binding: CredentialBinding(profile: profile))
    }

    /// The bytes a later session should receive for this (profile, slot).
    func expect(_ text: String, profileID: ProfileID, slot: CredentialSlotID) {
        lock.withLock { expected[profileID, default: [:]][slot] = Array(text.utf8) }
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        .ready
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let session = lock.withLock {
            let made = FakeEngineSession(attemptID: attemptID, profileName: profile.displayName, expected: expected[profile.id] ?? [:])
            sessionsByAttempt[attemptID] = made
            return made
        }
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
    /// The display name of the profile snapshot the attempt started with.
    let profileName: String
    let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let lock = NSLock()
    private let expected: [CredentialSlotID: [UInt8]]
    private var receivedSlots: Set<CredentialSlotID> = []
    private var matched: [CredentialSlotID: Bool] = [:]

    init(attemptID: AttemptID, profileName: String, expected: [CredentialSlotID: [UInt8]]) {
        self.attemptID = attemptID
        self.profileName = profileName
        self.expected = expected
        (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    /// Per expected slot, whether the received bytes equalled the expected
    /// ones. Compared inside the borrow; no copy of a secret is kept.
    var matches: [CredentialSlotID: Bool] {
        lock.withLock { matched }
    }

    /// The slots that held a value when the engine started.
    var startedWith: Set<CredentialSlotID> {
        lock.withLock { receivedSlots }
    }

    func emit(_ event: EngineEvent) {
        continuation.yield(event)
    }

    func start(credentials: borrowing AttemptCredentials) async {
        let slots = credentials.slots
        var results: [CredentialSlotID: Bool] = [:]
        for (slot, bytes) in expected {
            results[slot] = credentials.withSecret(slot) { secret in
                secret.withUnsafeBytes { $0.elementsEqual(bytes) }
            } ?? false
        }
        lock.withLock {
            receivedSlots = slots
            matched = results
        }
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
