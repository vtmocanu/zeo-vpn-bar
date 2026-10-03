import Foundation
import VPNCore
import VPNRuntime

/// A minimal test-only engine for the integration target. It declares one
/// password slot, records per attempt whether the lent secret matched the
/// value registered for its profile (a Bool, never the bytes), and emits
/// events only when a test asks.
final class IntegrationEngine: EngineAdapter, @unchecked Sendable {
    static let login = CredentialSlotID(rawValue: "login-password")!

    let backend: VPNBackend = .openConnect
    private let lock = NSLock()
    private var expected: [ProfileID: [UInt8]] = [:]
    private var sessions: [AttemptID: Session] = [:]

    func expect(_ bytes: [UInt8], for profileID: ProfileID) {
        lock.withLock { expected[profileID] = bytes }
    }

    func session(_ attemptID: AttemptID) -> Session? {
        lock.withLock { sessions[attemptID] }
    }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [try! CredentialSlotDescriptor(id: Self.login, kind: .password, persistencePolicy: .allowed, label: "Password")]
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        .ready
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let session = lock.withLock {
            let session = Session(attemptID: attemptID, expected: expected[profile.id])
            sessions[attemptID] = session
            return session
        }
        return session
    }

    final class Session: EngineSession, @unchecked Sendable {
        let attemptID: AttemptID
        let events: AsyncStream<EngineEvent>
        private let continuation: AsyncStream<EngineEvent>.Continuation
        private let expected: [UInt8]?
        private let lock = NSLock()
        private var matched: Bool?
        private var stopped = false

        init(attemptID: AttemptID, expected: [UInt8]?) {
            self.attemptID = attemptID
            self.expected = expected
            (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
        }

        /// Whether the lent secret matched at start; nil before start.
        var secretMatched: Bool? { lock.withLock { matched } }
        var isStopped: Bool { lock.withLock { stopped } }

        func emit(_ kind: EngineEventKind) {
            continuation.yield(EngineEvent(attemptID: attemptID, kind: kind))
        }

        func start(credentials: borrowing AttemptCredentials) async {
            let expected = self.expected
            let result = credentials.withSecret(IntegrationEngine.login) { secret in
                secret.withUnsafeBytes { bytes in expected.map { bytes.elementsEqual($0) } ?? false }
            } ?? false
            lock.withLock { matched = result }
        }

        /// Answers every prompt as stale; the response is dropped, which wipes it.
        func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
            _ = consume response
            return .stalePrompt
        }

        func cancelChallenge(promptID: ChallengePromptID) async {}

        func stop() async {
            lock.withLock { stopped = true }
            continuation.finish()
        }
    }
}

/// Polls `condition` until it holds or `timeout` passes.
func eventually(timeout: Duration = .seconds(30), _ condition: @Sendable () async -> Bool) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while clock.now < deadline {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(2))
    }
    return await condition()
}
