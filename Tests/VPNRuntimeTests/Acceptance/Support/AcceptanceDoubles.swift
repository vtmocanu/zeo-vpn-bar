import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// Namespace for the independent acceptance suite's own doubles. Everything the
/// acceptance tests rely on lives here, so they do not depend on (or inherit the
/// assumptions of) the implementation's own test support.
enum Acceptance {}

// MARK: - Latch and settling

extension Acceptance {
    /// A one-shot latch that parks callers until opened, counting arrivals so a
    /// test can prove a double is actually suspended before racing it.
    final class Latch: @unchecked Sendable {
        private let lock = NSLock()
        private var opened = false
        private var parked: [CheckedContinuation<Void, Never>] = []
        private var arrivals = 0

        var arrived: Int { lock.withLock { arrivals } }

        func pass() async {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let through: Bool = lock.withLock {
                    arrivals += 1
                    if opened { return true }
                    parked.append(continuation)
                    return false
                }
                if through { continuation.resume() }
            }
        }

        func open() {
            let waiting: [CheckedContinuation<Void, Never>] = lock.withLock {
                opened = true
                defer { parked.removeAll() }
                return parked
            }
            for continuation in waiting { continuation.resume() }
        }
    }

    /// Polls on real time until `condition` holds or the bound elapses. Only for
    /// cross-actor settling; runtime deadlines use ``TestClock``.
    static func eventually(
        within bound: Duration = .seconds(30),
        _ condition: @Sendable () async -> Bool
    ) async -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: bound)
        while clock.now < deadline {
            if await condition() { return true }
            try? await Task.sleep(for: .milliseconds(2))
        }
        return await condition()
    }

    /// Whether `condition` holds at every poll across a real-time window. Used for
    /// negative claims ("this never changes"), which no single read can prove.
    static func holds(
        for window: Duration = .milliseconds(200),
        _ condition: @Sendable () async -> Bool
    ) async -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: window)
        while clock.now < deadline {
            if !(await condition()) { return false }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return await condition()
    }

    /// Runs `body` and returns the typed runtime error it threw, if any. A
    /// non-runtime error is reported as a distinct marker so it cannot pass as nil.
    static func runtimeError(_ body: () async throws -> Void) async -> RuntimeErrorCapture {
        do {
            try await body()
            return .none
        } catch let error as RuntimeError {
            return .runtime(error)
        } catch {
            return .foreign(String(describing: type(of: error)))
        }
    }

    enum RuntimeErrorCapture: Equatable {
        case none
        case runtime(RuntimeError)
        case foreign(String)
    }
}

// MARK: - Clock

extension Acceptance {
    /// Time moves only on ``advance(by:)``.
    final class TestClock: Clock, @unchecked Sendable {
        struct Instant: InstantProtocol {
            var elapsed: Duration

            func advanced(by duration: Duration) -> Instant { Instant(elapsed: elapsed + duration) }
            func duration(to other: Instant) -> Duration { other.elapsed - elapsed }
            static func < (lhs: Instant, rhs: Instant) -> Bool { lhs.elapsed < rhs.elapsed }
        }

        private struct Waiter {
            let deadline: Instant
            let continuation: CheckedContinuation<Void, any Error>
        }

        private let lock = NSLock()
        private var current = Instant(elapsed: .zero)
        private var waiters: [UUID: Waiter] = [:]
        private var cancelledEarly: Set<UUID> = []

        var now: Instant { lock.withLock { current } }
        var minimumResolution: Duration { .zero }
        var sleeperCount: Int { lock.withLock { waiters.count } }

        func sleep(until deadline: Instant, tolerance: Duration?) async throws {
            let token = UUID()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                    let immediate: Result<Void, any Error>? = lock.withLock {
                        if cancelledEarly.remove(token) != nil { return .failure(CancellationError()) }
                        if deadline <= current { return .success(()) }
                        waiters[token] = Waiter(deadline: deadline, continuation: continuation)
                        return nil
                    }
                    if let immediate { continuation.resume(with: immediate) }
                }
            } onCancel: {
                let waiter: Waiter? = lock.withLock {
                    if let waiter = waiters.removeValue(forKey: token) { return waiter }
                    cancelledEarly.insert(token)
                    return nil
                }
                waiter?.continuation.resume(throwing: CancellationError())
            }
        }

        func advance(by duration: Duration) {
            let due: [Waiter] = lock.withLock {
                current = current.advanced(by: duration)
                let ready = waiters.filter { $0.value.deadline <= current }
                for key in ready.keys { waiters.removeValue(forKey: key) }
                return Array(ready.values)
            }
            for waiter in due { waiter.continuation.resume() }
        }
    }
}

// MARK: - Engine double

extension Acceptance {
    static let loginPassword = CredentialSlotID(rawValue: "login-password")!
    static let certificatePassphrase = CredentialSlotID(rawValue: "certificate-passphrase")!
    static let privateKeyPassphrase = CredentialSlotID(rawValue: "private-key-passphrase")!

    static func descriptor(
        _ slot: CredentialSlotID,
        policy: CredentialPersistencePolicy = .allowed
    ) -> CredentialSlotDescriptor {
        let kind: CredentialSlotKind = slot == loginPassword ? .password : .passphrase
        return try! CredentialSlotDescriptor(id: slot, kind: kind, persistencePolicy: policy, label: "Test secret")
    }

    /// A scriptable engine adapter. It never emits on its own. Sessions compare
    /// received credentials INSIDE the borrow against registered values and keep
    /// only booleans, never bytes.
    final class Engine: EngineAdapter, @unchecked Sendable {
        let backend: VPNBackend
        let descriptors: [CredentialSlotDescriptor]

        private let lock = NSLock()
        private var made: [Session] = []
        private var registered: [ProfileID: [CredentialSlotID: [UInt8]]] = [:]
        private var stopLatch: Latch?
        private var startLatch: Latch?
        private var profilesSeen: [VPNProfile] = []

        init(backend: VPNBackend = .openConnect, descriptors: [CredentialSlotDescriptor]? = nil) {
            self.backend = backend
            self.descriptors = descriptors ?? [Acceptance.descriptor(Acceptance.loginPassword)]
        }

        /// Registers the value `profileID` must receive for `slot`.
        func register(_ bytes: [UInt8], for profileID: ProfileID, slot: CredentialSlotID) {
            lock.withLock { registered[profileID, default: [:]][slot] = bytes }
        }

        /// Sessions made after this call park in `stop()` until `latch` opens.
        func parkStops(on latch: Latch?) {
            lock.withLock { stopLatch = latch }
        }

        /// Sessions made after this call park at the top of `start`, before
        /// reading any credential, until `latch` opens.
        func parkStarts(on latch: Latch?) {
            lock.withLock { startLatch = latch }
        }

        var sessions: [Session] { lock.withLock { made } }

        func sessions(for profileID: ProfileID) -> [Session] {
            lock.withLock { made.filter { $0.profileID == profileID } }
        }

        /// The profile snapshots the runtime handed to `makeSession`.
        var profilesHandedToSessions: [VPNProfile] { lock.withLock { profilesSeen } }

        func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
            descriptors
        }

        func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
            .ready
        }

        func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
            let session: Session = lock.withLock {
                let own = registered[profile.id] ?? [:]
                var foreign: [[UInt8]] = []
                for (id, values) in registered where id != profile.id { foreign.append(contentsOf: values.values) }
                let session = Session(
                    profileID: profile.id,
                    attemptID: attemptID,
                    own: own,
                    foreign: foreign,
                    stopLatch: stopLatch,
                    startLatch: startLatch
                )
                made.append(session)
                profilesSeen.append(profile)
                return session
            }
            return session
        }
    }

    final class Session: EngineSession, @unchecked Sendable {
        struct Received: Equatable {
            /// The received bytes equal the value registered for this profile.
            var matchesOwn: Bool
            /// The received bytes equal a value registered for another profile.
            var matchesForeign: Bool
        }

        let profileID: ProfileID
        let attemptID: AttemptID
        let events: AsyncStream<EngineEvent>

        private let continuation: AsyncStream<EngineEvent>.Continuation
        private let own: [CredentialSlotID: [UInt8]]
        private let foreign: [[UInt8]]
        private let stopLatch: Latch?
        private let startLatch: Latch?
        private let lock = NSLock()
        private var starts = 0
        private var stops = 0
        private var received: [CredentialSlotID: Received] = [:]

        init(
            profileID: ProfileID,
            attemptID: AttemptID,
            own: [CredentialSlotID: [UInt8]],
            foreign: [[UInt8]],
            stopLatch: Latch?,
            startLatch: Latch? = nil
        ) {
            self.profileID = profileID
            self.attemptID = attemptID
            self.own = own
            self.foreign = foreign
            self.stopLatch = stopLatch
            self.startLatch = startLatch
            (events, continuation) = AsyncStream.makeStream(of: EngineEvent.self)
        }

        var startCount: Int { lock.withLock { starts } }
        var stopCount: Int { lock.withLock { stops } }
        var receivedSlots: [CredentialSlotID: Received] { lock.withLock { received } }

        /// Emits an event tagged with this session's own attempt.
        func emit(_ kind: EngineEventKind) {
            continuation.yield(EngineEvent(attemptID: attemptID, kind: kind))
        }

        /// Emits an arbitrary event through this session's stream.
        func inject(_ event: EngineEvent) {
            continuation.yield(event)
        }

        func start(credentials: borrowing AttemptCredentials) async {
            if let startLatch { await startLatch.pass() }
            var seen: [CredentialSlotID: Received] = [:]
            for slot in credentials.slots {
                let want = own[slot]
                let others = foreign
                seen[slot] = credentials.withSecret(slot) { secret in
                    secret.withUnsafeBytes { bytes in
                        Received(
                            matchesOwn: want.map { bytes.elementsEqual($0) } ?? false,
                            matchesForeign: others.contains { bytes.elementsEqual($0) }
                        )
                    }
                }
            }
            lock.withLock {
                starts += 1
                received = seen
            }
        }

        /// Answers every prompt as stale; the response is dropped, which wipes it.
        func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
            _ = consume response
            return .stalePrompt
        }

        func cancelChallenge(promptID: ChallengePromptID) async {}

        func stop() async {
            if let stopLatch { await stopLatch.pass() }
            lock.withLock { stops += 1 }
            continuation.finish()
        }
    }
}

// MARK: - Helper lease double

extension Acceptance {
    /// A scripted helper: FIFO reply queues per operation and an ordered call
    /// log. Defaults model a healthy helper (create applies and replies; remove
    /// and recover remove an applied lease, else report it absent).
    final class Helper: HelperLeaseService, @unchecked Sendable {
        enum Call: Equatable, Sendable {
            case create(ProfileID, OperationID)
            case remove(ProfileID, LeaseID)
            case recover(ProfileID, OperationID)

            var profileID: ProfileID {
                switch self {
                case .create(let id, _), .remove(let id, _), .recover(let id, _): return id
                }
            }
        }

        enum CreateScript: Sendable {
            case created
            case alreadyCreated
            case fail(HelperFailure)
            /// The helper applied the create but the reply never arrived.
            case appliedButReplyLost
            /// Parks until the latch opens, then applies and replies `created`.
            case parked(Latch)
        }

        enum ReleaseScript: Sendable {
            case removed
            case alreadyAbsent
            case fail(HelperFailure)
            case parked(Latch, then: LeaseReleaseOutcome)
        }

        /// A distinctive capability pattern for hygiene scans.
        static let capabilityPattern: [UInt8] = (0..<32).map { UInt8(truncatingIfNeeded: 0x3B + $0 * 11) }

        private let lock = NSLock()
        private var log: [Call] = []
        private var createQueue: [CreateScript] = []
        private var removeQueue: [ReleaseScript] = []
        private var recoverQueue: [ReleaseScript] = []
        private var live: [OperationID: LeaseID] = [:]
        private var leaseProfiles: [LeaseID: ProfileID] = [:]
        private var createFailures: [ProfileID: HelperFailure] = [:]
        private var recoverFailures: [ProfileID: HelperFailure] = [:]

        /// Every create (and recover) for `profileID` fails with this, ahead of
        /// the scripted queues, until cleared with nil. Models one persistently
        /// failing profile beside healthy ones.
        func failCreates(for profileID: ProfileID, with failure: HelperFailure?) {
            lock.withLock { createFailures[profileID] = failure }
        }

        func failRecovers(for profileID: ProfileID, with failure: HelperFailure?) {
            lock.withLock { recoverFailures[profileID] = failure }
        }

        var calls: [Call] { lock.withLock { log } }
        var liveLeases: [OperationID: LeaseID] { lock.withLock { live } }

        func calls(for profileID: ProfileID) -> [Call] {
            calls.filter { $0.profileID == profileID }
        }

        var createdOperations: [OperationID] {
            calls.compactMap { if case .create(_, let op) = $0 { return op } else { return nil } }
        }

        func scriptCreate(_ replies: CreateScript...) { lock.withLock { createQueue += replies } }
        func scriptRemove(_ replies: ReleaseScript...) { lock.withLock { removeQueue += replies } }
        func scriptRecover(_ replies: ReleaseScript...) { lock.withLock { recoverQueue += replies } }

        func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
            let script: CreateScript = lock.withLock {
                log.append(.create(profileID, operationID))
                if let failure = createFailures[profileID] { return .fail(failure) }
                return createQueue.isEmpty ? .created : createQueue.removeFirst()
            }
            switch script {
            case .created:
                return apply(profileID, operationID)
            case .alreadyCreated:
                let leaseID: LeaseID = lock.withLock {
                    let id = live[operationID] ?? LeaseID()
                    live[operationID] = id
                    leaseProfiles[id] = profileID
                    return id
                }
                return .alreadyCreated(leaseID: leaseID)
            case .fail(let failure):
                return .failed(failure)
            case .appliedButReplyLost:
                _ = apply(profileID, operationID)
                return .failed(.unavailable)
            case .parked(let latch):
                await latch.pass()
                return apply(profileID, operationID)
            }
        }

        func leaseRemove(
            profileID: ProfileID,
            leaseID: LeaseID,
            capability: borrowing LeaseCapability
        ) async -> LeaseReleaseOutcome {
            let script: ReleaseScript? = lock.withLock {
                log.append(.remove(profileID, leaseID))
                return removeQueue.isEmpty ? nil : removeQueue.removeFirst()
            }
            guard let script else {
                let existed: Bool = lock.withLock {
                    guard let op = live.first(where: { $0.value == leaseID })?.key else { return false }
                    live.removeValue(forKey: op)
                    return true
                }
                return existed ? .removed : .failed(.protocolError(.notFound))
            }
            return await play(script)
        }

        func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
            let script: ReleaseScript? = lock.withLock {
                log.append(.recover(profileID, operationID))
                if let failure = recoverFailures[profileID] { return .fail(failure) }
                return recoverQueue.isEmpty ? nil : recoverQueue.removeFirst()
            }
            guard let script else {
                let existed = lock.withLock { live.removeValue(forKey: operationID) != nil }
                return existed ? .removed : .alreadyAbsent
            }
            return await play(script)
        }

        private func play(_ script: ReleaseScript) async -> LeaseReleaseOutcome {
            switch script {
            case .removed: return .removed
            case .alreadyAbsent: return .alreadyAbsent
            case .fail(let failure): return .failed(failure)
            case .parked(let latch, let outcome):
                await latch.pass()
                return outcome
            }
        }

        private func apply(_ profileID: ProfileID, _ operationID: OperationID) -> LeaseCreateOutcome {
            let leaseID = LeaseID()
            lock.withLock {
                live[operationID] = leaseID
                leaseProfiles[leaseID] = profileID
            }
            let capability = try! LeaseCapability(copying: Self.capabilityPattern)
            return .created(leaseID: leaseID, capability: capability)
        }
    }
}
