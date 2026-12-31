import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime

/// Brief A10-3: once the engine's start has returned, the attempt's secret box
/// is empty, even while the attempt stays connected. Nothing else observes
/// the post-start wipe: the box is private to the runtime and only lent to
/// the engine during `start`.
///
/// The probe engine keeps a reference to the lent box by reading the first
/// stored property of `AttemptCredentials` through its borrow, a white-box
/// step a real engine cannot take through the public API. It checks the box
/// held the secret while lent, so an empty box later is the wipe, not a
/// misread.
@Test(.timeLimit(.minutes(1)))
func theSecretBoxIsEmptyOnceStartHasReturned() async throws {
    // The probe reads the box from the start of `AttemptCredentials`, before
    // the binding. A new stored property changes its size, so this stops the
    // test loudly instead of letting it misread the box.
    try #require(MemoryLayout<AttemptCredentials>.size == MemoryLayout<(AttemptSecrets, CredentialBinding)>.size)
    try #require(MemoryLayout<AttemptCredentials>.alignment == MemoryLayout<(AttemptSecrets, CredentialBinding)>.alignment)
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
        profileID: profile.id, descriptor: descriptor, binding: CredentialBinding(profile: profile),
        secret: SecretBytes(copying: RuntimeFixtures.secretA)
    )

    let engine = BoxProbeEngine(slot: login)
    let coordinator = RuntimeCoordinator(
        profileStore: profileStore,
        credentialStore: credentialStore,
        helper: ScriptedHelperLeaseService(),
        adapters: EngineAdapterRegistry(adapters: [engine]),
        clock: ManualClock(),
        timeouts: .default,
        observer: { _, _ in }
    )

    let attemptID = try await coordinator.connect(profileID: profile.id)
    let session = try #require(engine.session)
    #expect(session.slotsWhileLent == [login])
    session.emit(.authenticated)
    session.emit(.connected)
    #expect(await eventually { await coordinator.state(of: profile.id) == .connected(attemptID) })

    let box = try #require(session.box)
    #expect(box.slots.isEmpty)
    #expect(box.withSecret(login) { _ in true } == nil)
    await coordinator.disconnect(profileID: profile.id)
}

private final class BoxProbeEngine: EngineAdapter, @unchecked Sendable {
    let backend: VPNBackend = .openConnect
    private let slot: CredentialSlotID
    private let lock = NSLock()
    private var made: Session?

    init(slot: CredentialSlotID) {
        self.slot = slot
    }

    var session: Session? { lock.withLock { made } }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [try! CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Secret")]
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        .ready
    }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let session = Session(attemptID: attemptID)
        lock.withLock { made = session }
        return session
    }

    final class Session: EngineSession, @unchecked Sendable {
        let attemptID: AttemptID
        let events: AsyncStream<EngineEvent>
        private let continuation: AsyncStream<EngineEvent>.Continuation
        private let lock = NSLock()
        private var kept: AttemptSecrets?
        private var lent: Set<CredentialSlotID> = []

        init(attemptID: AttemptID) {
            self.attemptID = attemptID
            (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
        }

        var box: AttemptSecrets? { lock.withLock { kept } }
        var slotsWhileLent: Set<CredentialSlotID> { lock.withLock { lent } }

        func emit(_ kind: EngineEventKind) {
            continuation.yield(EngineEvent(attemptID: attemptID, kind: kind))
        }

        func start(credentials: borrowing AttemptCredentials) async {
            // `AttemptCredentials` begins with a class reference, the box.
            let box = withUnsafePointer(to: credentials) {
                UnsafeRawPointer($0).load(as: AttemptSecrets.self)
            }
            // Read through the loaded reference, so the check below proves it
            // is the lent box.
            let slots = box.slots
            lock.withLock {
                kept = box
                lent = slots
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
}

/// Brief A17-4: an attempt ended before its engine ever started (here, while
/// it waits for a prompted slot with another slot already loaded) wipes its
/// secret box on the end path itself. No engine was lent the box, so the
/// test reaches it by reflection through the coordinator's private runtime
/// and attempt, a white-box step taken only while the runtime is idle.
@Test(.timeLimit(.minutes(1)))
func anAttemptEndedBeforeStartWipesItsSecretBox() async throws {
    let login = FakeEngineAdapter.loginPassword
    let passphrase = FakeEngineAdapter.certificatePassphrase
    let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [profile], slots: [login, passphrase])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: profile.id, slot: login)

    let attemptID = try await h.coordinator.connect(profileID: profile.id)
    #expect(await h.coordinator.state(of: profile.id) == .waitingForAuthentication(attemptID, .credentials([passphrase])))
    let box = try #require(secretBox(of: h.coordinator, profile.id))
    // The saved slot is loaded; the prompted one is not.
    #expect(box.slots == [login])

    await h.coordinator.disconnect(profileID: profile.id)
    #expect(await h.coordinator.state(of: profile.id) == .failed(.userCancelled))
    #expect(h.adapter.sessions.isEmpty)
    #expect(box.slots.isEmpty)
    #expect(box.withSecret(login) { _ in true } == nil)
}

/// The current attempt's secret box, read by reflection:
/// coordinator.runtimes[id].current.secrets.
private func secretBox(of coordinator: RuntimeCoordinator, _ id: ProfileID) -> AttemptSecrets? {
    func child(_ value: Any, _ label: String) -> Any? {
        Mirror(reflecting: value).children.first { $0.label == label }?.value
    }
    func unwrap(_ value: Any) -> Any? {
        let mirror = Mirror(reflecting: value)
        guard mirror.displayStyle == .optional else { return value }
        return mirror.children.first?.value
    }
    guard let runtimes = child(coordinator, "runtimes") as? [ProfileID: ProfileRuntime],
          let runtime = runtimes[id],
          let current = child(runtime, "current").flatMap(unwrap),
          let secrets = child(current, "secrets") as? AttemptSecrets
    else { return nil }
    return secrets
}
