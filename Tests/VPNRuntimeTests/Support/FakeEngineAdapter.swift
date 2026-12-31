import Foundation
import VPNCore
import VPNRuntime

/// The deterministic test-only engine. It lives only in this test target, so no
/// fake engine can ship in a production build. It declares the three fixed slot
/// IDs and never emits an event on its own: tests drive every event explicitly.
final class FakeEngineAdapter: EngineAdapter, @unchecked Sendable {
    static let loginPassword = CredentialSlotID(rawValue: "login-password")!
    static let certificatePassphrase = CredentialSlotID(rawValue: "certificate-passphrase")!
    static let privateKeyPassphrase = CredentialSlotID(rawValue: "private-key-passphrase")!

    let backend: VPNBackend

    private let lock = NSLock()
    private var declared: [CredentialSlotID]
    private var sessionsByAttempt: [AttemptID: FakeEngineSession] = [:]
    private var leasesByAttempt: [AttemptID: EngineLeaseHandle] = [:]
    private var order: [FakeEngineSession] = []
    /// Expected bytes per (profile, slot). A session compares what it receives
    /// against these INSIDE the borrow and records only a Bool.
    private var expected: [ProfileID: [CredentialSlotID: [UInt8]]] = [:]
    private var stopGate: AsyncGate?
    private var startGate: AsyncGate?
    private var readinessHook: (@Sendable () -> Void)?
    private var readinessGate: AsyncGate?
    private var readinessAnswer = EngineProfileReadiness.ready
    private var hasSignIn = true

    init(backend: VPNBackend = .openConnect, slots: [CredentialSlotID]? = nil) {
        self.backend = backend
        self.declared = slots ?? [Self.loginPassword, Self.certificatePassphrase, Self.privateKeyPassphrase]
    }

    var declaredSlots: [CredentialSlotID] {
        lock.withLock { declared }
    }

    func expect(_ bytes: [UInt8], profileID: ProfileID, slot: CredentialSlotID) {
        lock.withLock { expected[profileID, default: [:]][slot] = bytes }
    }

    /// Runs inside every later readiness check. During a connect that is after
    /// the coordinator read the profile and before the runtime admits it.
    func onReadiness(_ hook: (@Sendable () -> Void)?) {
        lock.withLock { readinessHook = hook }
    }

    /// Later readiness checks wait here until the gate opens, and then give
    /// this answer.
    func gateReadiness(_ gate: AsyncGate?, answer: EngineProfileReadiness = .ready) {
        lock.withLock { (readinessGate, readinessAnswer) = (gate, answer) }
    }

    /// The engine's own settings are gone when it is asked for the sign-in.
    func loseSignIn() { lock.withLock { hasSignIn = false } }

    func plainSignIn(_ profile: VPNProfile) -> EngineSignIn {
        EngineSignIn(slots: credentialSlots(for: profile), binding: CredentialBinding(profile: profile))
    }

    func signIn(for profile: VPNProfile) async -> EngineSignIn? {
        lock.withLock { hasSignIn } ? plainSignIn(profile) : nil
    }

    /// Future sessions park in `stop()` until the gate opens.
    func gateStops(_ gate: AsyncGate?) {
        lock.withLock { stopGate = gate }
    }

    /// Future sessions park in `start()` BEFORE reading their credentials
    /// until the gate opens.
    func gateStarts(_ gate: AsyncGate?) {
        lock.withLock { startGate = gate }
    }

    func session(for attemptID: AttemptID) -> FakeEngineSession? {
        lock.withLock { sessionsByAttempt[attemptID] }
    }

    /// The lease handle the runtime passed for `attemptID`.
    func lease(for attemptID: AttemptID) -> EngineLeaseHandle? {
        lock.withLock { leasesByAttempt[attemptID] }
    }

    var sessions: [FakeEngineSession] {
        lock.withLock { order }
    }

    // MARK: EngineAdapter

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        let slots = lock.withLock { declared }
        return slots.map { slot in
            let kind: CredentialSlotKind = slot == Self.loginPassword ? .password : .passphrase
            // Fixed neutral labels; construction cannot fail for these values.
            return try! CredentialSlotDescriptor(id: slot, kind: kind, persistencePolicy: .allowed, label: "Secret")
        }
    }

    func readiness(for profile: VPNProfile) async -> EngineProfileReadiness {
        let (hook, gate, answer) = lock.withLock { (readinessHook, readinessGate, readinessAnswer) }
        hook?()
        await gate?.wait()
        return answer
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let (expectedForProfile, gate, beforeStart) = lock.withLock { (expected[profile.id] ?? [:], stopGate, startGate) }
        let session = FakeEngineSession(
            profileID: profile.id,
            attemptID: attemptID,
            expected: expectedForProfile,
            stopGate: gate,
            startGate: beforeStart
        )
        lock.withLock {
            sessionsByAttempt[attemptID] = session
            leasesByAttempt[attemptID] = lease
            order.append(session)
        }
        return session
    }
}

final class FakeEngineSession: EngineSession, @unchecked Sendable {
    let profileID: ProfileID
    let attemptID: AttemptID
    let events: AsyncStream<EngineEvent>

    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let expected: [CredentialSlotID: [UInt8]]
    private let stopGate: AsyncGate?
    private let startGate: AsyncGate?
    private let lock = NSLock()
    private var starts = 0
    private var stops = 0
    private var received: [CredentialSlotID: Bool] = [:]
    private var challengeDelivery: ChallengeDelivery = .stalePrompt
    private var challengeGate: AsyncGate?
    private var challengeCalls: [ChallengePromptID] = []
    private var cancelledPrompts: [ChallengePromptID] = []

    func configureChallenges(delivery: ChallengeDelivery, gate: AsyncGate? = nil) {
        lock.withLock { challengeDelivery = delivery; challengeGate = gate }
    }

    var deliveredPrompts: [ChallengePromptID] { lock.withLock { challengeCalls } }
    var cancelledChallengePrompts: [ChallengePromptID] { lock.withLock { cancelledPrompts } }

    func finishEvents() { continuation.finish() }

    #if ZEOVPN_ROUTE_SLICE
    private var scriptedNetwork = EngineNetworkSnapshot()
    var networkSnapshot: EngineNetworkSnapshot { lock.withLock { scriptedNetwork } }
    func setNetwork(_ snapshot: EngineNetworkSnapshot) { lock.withLock { scriptedNetwork = snapshot } }
    /// Installed by `stop()` once it returns, as the real session's stop
    /// status reads would record it.
    private var networkAfterStop: EngineNetworkSnapshot?
    func setNetworkAfterStop(_ snapshot: EngineNetworkSnapshot) { lock.withLock { networkAfterStop = snapshot } }
    #endif

    init(
        profileID: ProfileID,
        attemptID: AttemptID,
        expected: [CredentialSlotID: [UInt8]],
        stopGate: AsyncGate?,
        startGate: AsyncGate? = nil
    ) {
        self.profileID = profileID
        self.attemptID = attemptID
        self.expected = expected
        self.stopGate = stopGate
        self.startGate = startGate
        (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    private var reconnects = 0
    private var acceptsReconnect = true
    var reconnectCount: Int { lock.withLock { reconnects } }
    func reconnect() async -> Bool { lock.withLock { reconnects += 1; return acceptsReconnect } }

    var startCount: Int { lock.withLock { starts } }
    var stopCount: Int { lock.withLock { stops } }

    /// For each slot received at start: whether its bytes matched the expected
    /// value registered for this profile. No bytes are retained.
    var receivedMatches: [CredentialSlotID: Bool] { lock.withLock { received } }

    /// Emits an event for this session's own attempt.
    func emit(_ kind: EngineEventKind) {
        continuation.yield(EngineEvent(attemptID: attemptID, kind: kind))
    }

    /// Emits an arbitrary event through this session's stream (for stale and
    /// cross-profile routing tests).
    func emitRaw(_ event: EngineEvent) {
        continuation.yield(event)
    }

    func start(credentials: borrowing AttemptCredentials) async {
        if let startGate { await startGate.wait() }
        var matches: [CredentialSlotID: Bool] = [:]
        for slot in credentials.slots {
            let want = expected[slot]
            matches[slot] = credentials.withSecret(slot) { secret in
                secret.withUnsafeBytes { bytes in want.map { bytes.elementsEqual($0) } ?? false }
            } ?? false
        }
        lock.withLock {
            starts += 1
            received = matches
        }
    }

    /// Records only the prompt ID and consumes every secret-bearing response.
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        let prompt = response.promptID
        _ = consume response
        let (delivery, gate) = lock.withLock { challengeCalls.append(prompt); return (challengeDelivery, challengeGate) }
        if let gate { await gate.wait() }
        return delivery
    }

    func cancelChallenge(promptID: ChallengePromptID) async { lock.withLock { cancelledPrompts.append(promptID) } }

    func stop() async {
        if let stopGate { await stopGate.wait() }
        #if ZEOVPN_ROUTE_SLICE
        lock.withLock { if let networkAfterStop { scriptedNetwork = networkAfterStop } }
        #endif
        lock.withLock { stops += 1 }
        continuation.finish()
    }
}
