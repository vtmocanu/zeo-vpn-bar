import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// W3 as a plain assertion (brief D8). An attempt that ends while its engine is
/// still inside `start` must leave the credentials the engine was lent intact
/// until `start` returns: the slots readable when `start` exits equal the slots
/// readable when it entered.
///
/// The engine reads the lent box off the runtime actor with no lock of its own,
/// the way a real engine would. The design wave's Thread Sanitizer run did not
/// report the premature wipe this guards against (brief D8), so the check is an
/// ordinary assertion and runs in the plain `swift test` lane.
@Test(.timeLimit(.minutes(1)))
func anAttemptEndedDuringAStartingEngineKeepsItsCredentialsUntilStartReturns() async throws {
    let login = FakeEngineAdapter.loginPassword
    let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let base = RuntimeFixtures.makeBase()
    defer { try? FileManager.default.removeItem(at: base) }
    let profileStore = ProfileStore(paths: ProfileStorePaths(baseDirectory: base))
    try await profileStore.load()
    try await profileStore.upsert(profile)
    let credentialStore = CredentialStore(backend: InMemoryCredentialBackend())
    let descriptor = try CredentialSlotDescriptor(id: login, kind: .password, persistencePolicy: .allowed, label: "Secret")
    try await credentialStore.save(
        profileID: profile.id,
        descriptor: descriptor,
        binding: CredentialBinding(profile: profile),
        secret: SecretBytes(copying: RuntimeFixtures.secretA)
    )

    let midStart = AsyncGate()
    let engine = SlowStartEngine(slot: login, expected: RuntimeFixtures.secretA, midStart: midStart)
    let coordinator = RuntimeCoordinator(
        profileStore: profileStore,
        credentialStore: credentialStore,
        helper: ScriptedHelperLeaseService(),
        adapters: EngineAdapterRegistry(adapters: [engine]),
        clock: ManualClock(),
        timeouts: .default,
        observer: { _, _ in }
    )

    let connecting = Task { try await coordinator.connect(profileID: profile.id) }
    // The engine has read its entry snapshot and is parked inside `start`.
    #expect(await eventually { midStart.arrivedCount == 1 })
    await coordinator.disconnect(profileID: profile.id)
    // The attempt has fully ended (its end path ran) while start is in flight.
    #expect(await coordinator.state(of: profile.id) == .failed(.userCancelled))

    midStart.open()
    _ = try await connecting.value
    let probe = try #require(engine.probe)
    #expect(probe.entry == [login: true])
    #expect(probe.exit == probe.entry)
}

/// One `start` observation: for each slot readable at that moment, whether its
/// bytes matched the expected value. No bytes are retained.
private struct StartProbe: Equatable {
    var entry: [CredentialSlotID: Bool]
    var exit: [CredentialSlotID: Bool]
}

/// An engine whose `start` snapshots the lent credentials, parks on a gate,
/// then snapshots them again before returning.
private final class SlowStartEngine: EngineAdapter, @unchecked Sendable {
    let backend: VPNBackend = .openConnect
    private let slot: CredentialSlotID
    private let expected: [UInt8]
    private let midStart: AsyncGate
    private let lock = NSLock()
    private var recorded: StartProbe?

    init(slot: CredentialSlotID, expected: [UInt8], midStart: AsyncGate) {
        self.slot = slot
        self.expected = expected
        self.midStart = midStart
    }

    var probe: StartProbe? { lock.withLock { recorded } }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [try! CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Secret")]
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        .ready
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        Session(owner: self)
    }

    fileprivate func record(_ probe: StartProbe) {
        lock.withLock { recorded = probe }
    }

    fileprivate func snapshot(_ credentials: borrowing AttemptCredentials) -> [CredentialSlotID: Bool] {
        var readable: [CredentialSlotID: Bool] = [:]
        for slot in credentials.slots {
            readable[slot] = credentials.withSecret(slot) { secret in
                secret.withUnsafeBytes { $0.elementsEqual(expected) }
            } ?? false
        }
        return readable
    }

    private final class Session: EngineSession, @unchecked Sendable {
        let events: AsyncStream<EngineEvent>
        private let continuation: AsyncStream<EngineEvent>.Continuation
        private let owner: SlowStartEngine

        init(owner: SlowStartEngine) {
            self.owner = owner
            (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
        }

        func start(credentials: borrowing AttemptCredentials) async {
            let entry = owner.snapshot(credentials)
            await owner.midStart.wait()
            let exit = owner.snapshot(credentials)
            owner.record(StartProbe(entry: entry, exit: exit))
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
}
