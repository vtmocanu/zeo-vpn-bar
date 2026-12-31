import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Security
import VPNCore

/// The shared collaborators every profile runtime uses. The coordinator owns
/// them; a runtime only borrows references.
struct RuntimeDependencies: Sendable {
    let profileStore: ProfileStore
    let credentialStore: CredentialStore
    let helper: any HelperLeaseService
    var engineService: any HelperEngineService = UnavailableHelperEngineService()
    let clock: any Clock<Duration>
    let timeouts: RuntimeTimeouts
    /// See ``ProfileCleanupDriver/takeBackApproval``.
    var takeBackApproval: @Sendable (ProfileID) async -> Bool = { _ in true }
    let observer: RuntimeStateObserver?
    var detailsObserver: RuntimeDetailsObserver? = nil
    var attemptEndObserver: RuntimeAttemptEndObserver? = nil
    var removalGate = HelperRemovalGate()
    /// Test seam: awaited before each per-profile query of a removal's scan.
    var beforeRemovalScanQuery: (@Sendable (ProfileID) async -> Void)?
    /// Test seam: awaited before an end report's read of the lease ledger.
    var beforeEndLedgerRead: (@Sendable () async -> Void)?
}

/// Proof of which hold closed the admission gate (a helper removal's or a
/// guarded quit's scan); only that hold can reopen it.
public struct HelperRemovalToken: Equatable, Sendable {
    fileprivate let id = UUID()
}

/// App-wide admission gate for new attempts. It refuses them while one owner
/// holds it (a helper removal, or a guarded quit's scan) and, once the app is
/// quitting, for good: `quitting` is sticky and no `open` clears it. Every
/// profile runtime reads it at its connect guard, in the same actor job that
/// makes the attempt current, so a runtime queried after `close` either
/// refused the connect or already reports the attempt.
final class HelperRemovalGate: @unchecked Sendable {
    enum Holder: Equatable {
        case removal
        case quitScan
    }

    private let lock = NSLock()
    private var owner: HelperRemovalToken?
    private var holder: Holder?
    private var quitting = false

    var isClosed: Bool { lock.withLock { owner != nil || quitting } }

    /// Why a new attempt is refused now; nil when admission is open.
    var refusal: RuntimeError? {
        lock.withLock {
            if quitting || holder == .quitScan { return .appQuitting }
            return owner == nil ? nil : .helperRemovalInProgress
        }
    }

    /// Closes the gate for `holder`, which becomes its only owner, or returns
    /// nil when another owner holds it or the app is quitting.
    func close(for holder: Holder = .removal) -> HelperRemovalToken? {
        lock.withLock {
            guard owner == nil, !quitting else { return nil }
            let token = HelperRemovalToken()
            owner = token
            self.holder = holder
            return token
        }
    }

    /// Releases the hold only if `token` still owns it, so an earlier hold's
    /// end cannot reopen the gate inside a later one. Admission stays refused
    /// once the app is quitting.
    func open(_ token: HelperRemovalToken) {
        lock.withLock {
            if owner == token {
                owner = nil
                holder = nil
            }
        }
    }

    /// Marks the app as quitting: admission is refused from now on.
    func markQuitting() {
        lock.withLock { quitting = true }
    }

    /// Marks the app as quitting only if `token` still owns the gate and no
    /// other quit marked it first, in one step, so no other hold can come
    /// between the check and the mark.
    func markQuitting(holding token: HelperRemovalToken) -> Bool {
        lock.withLock {
            guard owner == token, !quitting else { return false }
            quitting = true
            return true
        }
    }

    /// Whether `token` owns the gate now.
    func isHeld(by token: HelperRemovalToken) -> Bool {
        lock.withLock { owner == token }
    }
}

/// One profile's independent lifecycle, keyed by ``VPNCore/ProfileID``.
///
/// Reentrancy rule: every method captures its attempt before the first `await`
/// and re-checks that the attempt is still current (and in the expected phase)
/// after EVERY `await`, before any CredentialStore, helper, or ProfileStore call
/// or state mutation. A stale continuation returns without further effect,
/// compensating for work it already started: a lease its create produced, an
/// intent it recorded, or a candidate it staged. One deliberate exception: the
/// post-start secrets wipe in `advance` runs without the re-check, because an
/// attempt that ended during `start` skipped its own wipe and relies on it.
actor ProfileRuntime {
    private enum Phase: Equatable {
        case connecting
        case waitingForAuthentication(AuthenticationPrompt)
        case waitingForCredentialAccess
        case finalizingCredentials
        case connected
        case connectedWithPersistenceWarning
    }

    private enum LeaseSlot {
        case none
        case creating(OperationID)
        case held(HeldLease)
    }

    private enum EndReason: Equatable {
        case userDisconnect
        case failure(RuntimeFailureCause)
    }

    /// Per-attempt record. Only this actor touches it.
    private final class Attempt {
        let id: AttemptID
        /// Snapshot taken at attempt start; only handed to the adapter. The
        /// display name is never read from it.
        let profile: VPNProfile
        /// The servers of the attempt and how they are recognised: saved
        /// credentials are read and saved for these only.
        let binding: CredentialBinding
        let importID: OpenVPNImportID?
        let adapter: any EngineAdapter
        let descriptors: [CredentialSlotDescriptor]
        let secrets = AttemptSecrets()
        var phase: Phase = .connecting
        var latestChallenge: ChallengePromptID?
        var unresolved: [CredentialSlotID]
        var prompt: [CredentialSlotID]
        /// Why the saved value of a prompted slot was not used.
        var promptReasons: [CredentialSlotID: CredentialPromptContext.Reason] = [:]
        var staged: Set<CredentialSlotID> = []
        /// Slots whose remembered submit is awaiting staging. A second submit
        /// for the same slot is refused so it cannot withdraw the first's
        /// candidate.
        var submitting: Set<CredentialSlotID> = []
        /// The submission that holds the credential prompt, if one does.
        var claim: PromptClaim?
        /// Given back while one of its slots was still being staged: it accepts
        /// nothing more, and keeps others out until the staging is done.
        var claimReleased = false
        var warnings: [CredentialSlotID: Int32] = [:]
        var credentialsFinalized = false
        var lease: LeaseSlot = .none
        var session: (any EngineSession)?
        var consumer: Task<Void, Never>?
        var timer: Task<Void, Never>?
        var timerGeneration = 0
        /// Set when recovering this profile's earlier intents, or this
        /// attempt's own refused or lost create, did not confirm it gone; the
        /// attempt then reports cleanupPending, not failed. A failed release
        /// reports through `releaseLease`'s summary instead. An intent of a
        /// still-unanswered create is not recorded here: it is owned by the
        /// create's compensation, or by explicit retry, startup, or the next
        /// connect, and the attempt reports its failure cause.
        var owedCleanup: CleanupFailureCode?
        /// Set before the lease intent is written; cleared once the lease is
        /// held, or the create that gave none is confirmed gone. While set, an
        /// intent or a create may still be open although nothing is held.
        var leaseWorkOpen = false
        /// How long the attempt has been connected; nil until it is.
        var connectedFor: (@Sendable () -> Duration)?
        /// True while the engine holds the borrowed credentials view. The box
        /// is wiped when `start` returns, never underneath it.
        var starting = false

        init(id: AttemptID, profile: VPNProfile, adapter: any EngineAdapter, signIn: EngineSignIn, prompting: Set<CredentialSlotID>) {
            self.id = id
            self.profile = profile
            binding = signIn.binding
            importID = signIn.importID
            self.adapter = adapter
            descriptors = signIn.slots
            unresolved = descriptors.map(\.id).filter { !prompting.contains($0) }
            prompt = descriptors.map(\.id).filter { prompting.contains($0) }
        }
    }

    let profileID: ProfileID
    private let dependencies: RuntimeDependencies
    private let cleanupDriver: ProfileCleanupDriver

    private(set) var state: ProfileRuntimeState = .disconnected
    private var current: Attempt?
    private(set) var connectionDetails = RuntimeConnectionDetails.empty
    #if ZEOVPN_ROUTE_SLICE
    /// The lease operation whose confirmed removal would confirm the ended
    /// summary's cleanup, with the attempt that summary belongs to.
    private var endedNetworkOperation: (attemptID: AttemptID, operationID: OperationID)?
    #endif
    private var tearingDown = false
    /// The attempt the teardown in progress belongs to.
    private var tearingDownAttempt: AttemptID?
    private var teardownWaiters: [CheckedContinuation<Void, Never>] = []
    /// Set first by deletion; refuses connect, submit, and staging for this ID.
    private(set) var deleting = false
    /// The final state of an attempt that ended while deletion held the gate.
    /// Published if the deletion is abandoned, so the profile is usable again.
    private var deferredFinalState: ProfileRuntimeState?
    /// Lease operations owned by an attempt or an in-flight compensation. Their
    /// intents must not be recovered by startup or explicit cleanup retries.
    private(set) var activeOperations: Set<OperationID> = []
    /// Lease operations the helper confirmed gone. A failure that arrives later
    /// for one of them owes nothing.
    private var releasedOperations: Set<OperationID> = []

    init(profileID: ProfileID, dependencies: RuntimeDependencies) {
        self.profileID = profileID
        self.dependencies = dependencies
        cleanupDriver = ProfileCleanupDriver(
            profileStore: dependencies.profileStore,
            credentialStore: dependencies.credentialStore,
            helper: dependencies.helper,
            takeBackApproval: dependencies.takeBackApproval
        )
    }

    private var credentialStore: CredentialStore { dependencies.credentialStore }
    private var profileStore: ProfileStore { dependencies.profileStore }
    private var helper: any HelperLeaseService { dependencies.helper }

    /// Whether the state names an attempt (connecting through disconnecting).
    /// `connect` publishes the attempt's state in the same actor job that makes
    /// it current.
    var hasAttempt: Bool {
        state.attemptID != nil
    }

    /// Whether a remembered submit is waiting for the credential store.
    var isStaging: Bool {
        current?.submitting.isEmpty == false
    }

    var isIdle: Bool {
        current == nil && !tearingDown && !deleting && activeOperations.isEmpty
    }

    // MARK: Connect

    /// `attemptID` lets a caller know the attempt before any of its work
    /// runs (a sign-in prompt can keep this call suspended for as long as the
    /// user takes); it must be fresh. `stillWanted` is asked in the same actor
    /// job that makes the attempt current: a start withdrawn before that never
    /// becomes an attempt, and a disconnect after it finds one to end.
    /// `refusingOwedCleanup` is for a start no user asked for.
    func connect(
        profile: VPNProfile,
        adapter: any EngineAdapter,
        signIn: EngineSignIn,
        promptingFor prompting: Set<CredentialSlotID>,
        attemptID: AttemptID = AttemptID(),
        refusingOwedCleanup: Bool = false,
        stillWanted: @Sendable () -> Bool = { true }
    ) async throws -> AttemptID {
        guard !deleting else { throw RuntimeError.profileDeletionInProgress }
        if let refusal = dependencies.removalGate.refusal { throw refusal }
        guard current == nil, !tearingDown else { throw RuntimeError.attemptInProgress }
        switch state {
        case .disconnected, .failed:
            break
        case .cleanupPending(let summary) where summary.scope == .leaseRelease:
            // An unreleased earlier lease stays in the ledger for explicit
            // retry, startup, or deletion; it does not block a new attempt
            // of the user's.
            if refusingOwedCleanup { throw RuntimeError.cleanupOwed }
        default:
            throw RuntimeError.attemptInProgress
        }
        guard stillWanted() else { throw RuntimeError.startWithdrawn }

        let attempt = Attempt(id: attemptID, profile: profile, adapter: adapter, signIn: signIn, prompting: prompting)
        current = attempt
        // A new attempt replaces any ended summary, so a late cleanup
        // completion for the earlier attempt finds nothing to confirm.
        connectionDetails = RuntimeConnectionDetails(attemptID: attempt.id)
        #if ZEOVPN_ROUTE_SLICE
        endedNetworkOperation = nil
        #endif
        publishDetails()
        publish(.connecting(attempt.id))
        startConnectTimer(attempt)
        await advance(attempt)
        return attempt.id
    }

    /// Holds the credential prompt for one submission, so that two surfaces
    /// cannot answer it in turns. `displayed` is every slot the surface showed,
    /// also when it answers fewer; a prompt that asks for others by now is not
    /// the one the user saw.
    func claimPrompt(attemptID: AttemptID, displayed: Set<CredentialSlotID>) throws -> PromptClaim {
        guard !deleting else { throw RuntimeError.profileDeletionInProgress }
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard case .waitingForAuthentication(.credentials(let slots)) = attempt.phase else {
            throw RuntimeError.invalidPhase
        }
        guard Set(slots) == displayed else { throw RuntimeError.stalePrompt }
        guard attempt.claim == nil, attempt.submitting.isEmpty else { throw RuntimeError.promptBeingAnswered }
        let claim = PromptClaim()
        attempt.claim = claim
        return claim
    }

    /// Gives the prompt back; slots that were not accepted can be answered
    /// again, once a slot that is still being staged is settled. Does nothing
    /// for a claim that no longer holds.
    func releasePrompt(attemptID: AttemptID, claim: PromptClaim) {
        guard let attempt = current, attempt.id == attemptID, attempt.claim == claim else { return }
        attempt.claimReleased = true
        endReleasedClaim(attempt)
    }

    private func endReleasedClaim(_ attempt: Attempt) {
        guard attempt.claimReleased, attempt.submitting.isEmpty else { return }
        attempt.claim = nil
        attempt.claimReleased = false
    }

    /// Ends the attempt only while it waits for the user's credentials: a
    /// Cancel shown with the prompt must not end what came after it.
    func cancelCredentialPrompt(attemptID: AttemptID) async throws {
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard case .waitingForAuthentication(.credentials) = attempt.phase else { throw RuntimeError.invalidPhase }
        await end(attempt, .failure(.userCancelled))
    }

    /// Supplies a prompted slot's secret for the current attempt. While the
    /// prompt is claimed, only with that claim.
    func submitCredential(
        attemptID: AttemptID,
        slotID: CredentialSlotID,
        secret: consuming SecretBytes,
        remember: Bool,
        claim: PromptClaim? = nil
    ) async throws {
        guard !deleting else { throw RuntimeError.profileDeletionInProgress }
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard case .waitingForAuthentication(.credentials(let slots)) = attempt.phase else {
            throw RuntimeError.invalidPhase
        }
        guard attempt.claim == claim, claim == nil || !attempt.claimReleased else {
            throw claim == nil ? RuntimeError.promptBeingAnswered : RuntimeError.stalePrompt
        }
        guard slots.contains(slotID),
              !attempt.submitting.contains(slotID),
              let descriptor = attempt.descriptors.first(where: { $0.id == slotID })
        else {
            throw RuntimeError.unexpectedSlot
        }

        if remember {
            guard descriptor.persistencePolicy == .allowed else { throw RuntimeError.persistenceForbidden }
            let duplicate = AttemptSecrets.stagingDuplicate(of: secret)
            attempt.submitting.insert(slotID)
            defer {
                attempt.submitting.remove(slotID)
                endReleasedClaim(attempt)
            }
            do {
                try await credentialStore.stageCandidate(
                    profileID: profileID,
                    descriptor: descriptor,
                    attemptID: attemptID,
                    binding: attempt.binding,
                    secret: duplicate,
                    remember: true
                )
            } catch {
                throw Self.stagingError(error)
            }
            // Staging overwrites any candidate for the key, so a stale stage is
            // withdrawn immediately (discard only removes this attempt's own).
            guard isCurrent(attempt), attempt.prompt.contains(slotID) else {
                await credentialStore.discardCandidate(profileID: profileID, slotID: slotID, attemptID: attemptID)
                throw deleting ? RuntimeError.profileDeletionInProgress : RuntimeError.staleAttempt
            }
            attempt.staged.insert(slotID)
        }

        attempt.secrets.store(secret, for: slotID)
        attempt.prompt.removeAll { $0 == slotID }
        if attempt.prompt.isEmpty {
            attempt.claim = nil
            attempt.phase = .connecting
            publish(.connecting(attempt.id))
            startConnectTimer(attempt)
            await advance(attempt)
        } else {
            attempt.phase = .waitingForAuthentication(.credentials(attempt.prompt))
            publish(.waitingForAuthentication(attempt.id, .credentials(attempt.prompt)))
        }
    }

    /// Claims the current prompt before delivery, so reentrant submissions
    /// cannot answer it twice. Every refusal consumes and wipes the response.
    func submitChallengeResponse(
        attemptID: AttemptID,
        promptID: ChallengePromptID,
        response: consuming ChallengeResponse
    ) async throws {
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard response.promptID == promptID else { throw RuntimeError.stalePrompt }
        guard case .waitingForAuthentication(.engineChallenge(let form)) = attempt.phase,
              let session = attempt.session else {
            throw attempt.latestChallenge == nil ? RuntimeError.invalidPhase : RuntimeError.stalePrompt
        }
        guard form.promptID == promptID else { throw RuntimeError.stalePrompt }
        attempt.phase = .connecting
        publish(.connecting(attempt.id))
        startConnectTimer(attempt)
        let delivery = await session.submitChallengeResponse(response)
        guard isCurrent(attempt) else { throw RuntimeError.staleAttempt }
        if delivery == .stalePrompt {
            if attempt.phase == .connecting {
                cancelConnectTimer(attempt)
                attempt.phase = .waitingForAuthentication(.engineChallenge(form))
                publish(.waitingForAuthentication(attempt.id, .engineChallenge(form)))
            }
            throw RuntimeError.stalePrompt
        }
    }

    /// Ends runtime ownership before awaiting cancellation, so late frames or
    /// a finished stream cannot replace the user's cancellation outcome.
    func cancelChallenge(attemptID: AttemptID, promptID: ChallengePromptID) async throws {
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard case .waitingForAuthentication(.engineChallenge(let form)) = attempt.phase else {
            throw RuntimeError.invalidPhase
        }
        guard form.promptID == promptID else { throw RuntimeError.stalePrompt }
        await end(attempt, .failure(.userCancelled), cancelPromptID: promptID)
    }

    /// Re-reads saved credentials after an explicit retry or Keychain unlock
    /// notification; the runtime does not poll credential access.
    func retryCredentialAccess(attemptID: AttemptID) async throws {
        guard !deleting else { throw RuntimeError.profileDeletionInProgress }
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard attempt.phase == .waitingForCredentialAccess else { throw RuntimeError.invalidPhase }
        attempt.phase = .connecting
        publish(.connecting(attempt.id))
        startConnectTimer(attempt)
        await advance(attempt)
    }

    /// Retries persisting candidates whose commit hit a persistence warning.
    func retryCredentialPersistence(attemptID: AttemptID) async throws {
        guard !deleting else { throw RuntimeError.profileDeletionInProgress }
        guard let attempt = current, attempt.id == attemptID else { throw RuntimeError.staleAttempt }
        guard attempt.phase == .connectedWithPersistenceWarning else { throw RuntimeError.invalidPhase }

        for slot in attempt.warnings.keys.sorted(by: { $0.rawValue < $1.rawValue }) {
            guard isCurrent(attempt), attempt.phase == .connectedWithPersistenceWarning else { return }
            let outcome = await credentialStore.retryPersistence(
                profileID: profileID,
                slotID: slot,
                attemptID: attempt.id
            )
            guard isCurrent(attempt), attempt.phase == .connectedWithPersistenceWarning else { return }
            switch outcome {
            case .persistenceWarning(let status):
                attempt.warnings[slot] = status
            case .saved, .notPersistedMemoryOnly, .ignoredStaleAttempt, .noCandidate:
                // `.noCandidate` / `.ignoredStaleAttempt`: the candidate is gone
                // (for example Forget removed it), so there is nothing left to
                // retry and the warning no longer applies.
                attempt.warnings[slot] = nil
                attempt.staged.remove(slot)
            }
        }
        publishConnected(attempt)
    }

    /// Cancels an in-progress attempt or disconnects a connected one, returning
    /// once the attempt has fully ended.
    /// Disconnects only if `expected` is still the current attempt (or a
    /// teardown of it is in progress, which this joins), so a caller holding
    /// a stale view cannot end a newer attempt.
    func disconnect(expectedAttempt expected: AttemptID) async throws {
        if let attempt = current {
            guard attempt.id == expected else { throw RuntimeError.staleAttempt }
        } else {
            guard tearingDown, tearingDownAttempt == expected else { throw RuntimeError.staleAttempt }
        }
        await disconnect()
    }

    func disconnect() async {
        if let attempt = current {
            switch attempt.phase {
            case .connected, .connectedWithPersistenceWarning:
                await end(attempt, .userDisconnect)
            default:
                await end(attempt, .failure(.userCancelled))
            }
        } else if tearingDown {
            await waitForTeardown()
        }
    }

    // MARK: A frozen connection

    private func connected(_ attemptID: AttemptID) -> Attempt? {
        guard !deleting, let attempt = current, attempt.id == attemptID else { return nil }
        switch attempt.phase {
        case .connected, .connectedWithPersistenceWarning: return attempt
        default: return nil
        }
    }

    func reconnectFrozen(_ attemptID: AttemptID) async -> Bool {
        guard let attempt = connected(attemptID), !connectionDetails.isReconnecting else { return false }
        return await attempt.session?.reconnect() ?? false
    }

    func approveNames(_ digest: DNSProposalDigest, answer: NamesAnswerID, attemptID: AttemptID) async -> EngineCallOutcome<DNSApproveResult> {
        guard let attempt = connected(attemptID) else { return .leaseReleased }
        return await attempt.session?.approveNames(digest, answer: answer) ?? .leaseReleased
    }

    func endFrozen(_ attemptID: AttemptID) async {
        guard let attempt = connected(attemptID), !connectionDetails.isReconnecting else { return }
        await end(attempt, .failure(.stoppedPassingData))
    }

    // MARK: Attempt driver

    /// Resolves saved credentials, pauses for the user or the Keychain, then
    /// creates the lease and starts the engine.
    private func advance(_ attempt: Attempt) async {
        guard isCurrent(attempt), attempt.phase == .connecting else { return }

        while let slot = attempt.unresolved.first {
            let outcome: CredentialReadOutcome
            do {
                outcome = try await credentialStore.loadSecret(
                    profileID: profileID, slotID: slot, binding: attempt.binding
                )
            } catch let error as CredentialStoreError {
                guard isCurrent(attempt), attempt.phase == .connecting else { return }
                switch error {
                case .interactionNotAllowed:
                    enterWaitingForCredentialAccess(attempt)
                case .keychainFailure, .itemNotFound, .duplicateItem, .persistenceForbidden:
                    await end(attempt, .failure(.credentialStoreFailure(status: Self.status(error))))
                }
                return
            } catch {
                guard isCurrent(attempt), attempt.phase == .connecting else { return }
                await end(attempt, .failure(.credentialStoreFailure(status: errSecInternalError)))
                return
            }
            guard isCurrent(attempt), attempt.phase == .connecting else { return }
            switch consume outcome {
            case .found(let secret):
                attempt.secrets.store(secret, for: slot)
                attempt.unresolved.removeFirst()
            case .absent:
                attempt.prompt.append(slot)
                attempt.unresolved.removeFirst()
            case .savedForOtherServer:
                attempt.promptReasons[slot] = .savedForOtherServer
                attempt.prompt.append(slot)
                attempt.unresolved.removeFirst()
            case .savedWithoutServer:
                attempt.promptReasons[slot] = .savedWithoutServer
                attempt.prompt.append(slot)
                attempt.unresolved.removeFirst()
            case .waitingForCredentialAccess:
                enterWaitingForCredentialAccess(attempt)
                return
            }
        }

        if !attempt.prompt.isEmpty {
            cancelConnectTimer(attempt)
            // Before the state, so that the question never shows without it.
            connectionDetails.credentialPrompt = CredentialPromptContext(
                backend: attempt.profile.backend, endpoints: attempt.profile.endpoints, reasons: attempt.promptReasons
            )
            connectionDetails.promptedSlots = attempt.prompt.compactMap { id in attempt.descriptors.first { $0.id == id } }
            publishDetails()
            attempt.phase = .waitingForAuthentication(.credentials(attempt.prompt))
            publish(.waitingForAuthentication(attempt.id, .credentials(attempt.prompt)))
            return
        }

        guard await acquireLease(attempt) else { return }
        guard isCurrent(attempt), attempt.phase == .connecting else { return }

        guard case .held(let held) = attempt.lease else {
            // Unreachable: a successful acquire always holds the lease.
            await end(attempt, .failure(.helperDenied(.helper(.protocolError(.internalFailure)))))
            return
        }
        let session = attempt.adapter.makeSession(profile: attempt.profile, attemptID: attempt.id, lease: held.handle)
        attempt.session = session
        let attemptID = attempt.id
        // The consumer reads ONLY this session's stream and hands each event to
        // this runtime tagged with the attempt it was started for.
        attempt.consumer = Task { [weak self] in
            for await event in session.events {
                await self?.handle(event, sessionAttempt: attemptID)
            }
            await self?.streamEnded(sessionAttempt: attemptID)
        }
        let credentials = AttemptCredentials(box: attempt.secrets, binding: attempt.binding, importID: attempt.importID)
        attempt.starting = true
        await session.start(credentials: credentials)
        attempt.starting = false
        // Unconditional: this wipe also covers an attempt that ended while the
        // engine was starting, whose end skipped the wipe.
        attempt.secrets.wipe()
    }

    private func enterWaitingForCredentialAccess(_ attempt: Attempt) {
        cancelConnectTimer(attempt)
        attempt.phase = .waitingForCredentialAccess
        publish(.waitingForCredentialAccess(attempt.id))
    }

    // MARK: Engine events

    private func handle(_ event: EngineEvent, sessionAttempt: AttemptID) async {
        guard !deleting, let attempt = current, attempt.id == sessionAttempt, event.attemptID == attempt.id else {
            return
        }
        switch event.kind {
        case .authenticationChallenge(let form):
            switch attempt.phase {
            case .connecting, .waitingForAuthentication(.engineChallenge): break
            default: return
            }
            cancelConnectTimer(attempt)
            attempt.latestChallenge = form.promptID
            attempt.phase = .waitingForAuthentication(.engineChallenge(form))
            publish(.waitingForAuthentication(attempt.id, .engineChallenge(form)))

        case .authenticated:
            switch attempt.phase {
            case .connecting:
                break
            case .waitingForAuthentication(.engineChallenge):
                startConnectTimer(attempt)
            default:
                return
            }
            attempt.phase = .finalizingCredentials
            publish(.finalizingCredentials(attempt.id))
            for slot in attempt.staged.sorted(by: { $0.rawValue < $1.rawValue }) {
                guard !deleting, isCurrent(attempt), attempt.phase == .finalizingCredentials else { return }
                let outcome = await credentialStore.commitOnAuthenticationSuccess(
                    profileID: profileID,
                    slotID: slot,
                    attemptID: attempt.id
                )
                guard isCurrent(attempt) else { return }
                switch outcome {
                case .persistenceWarning(let status):
                    attempt.warnings[slot] = status
                case .saved, .notPersistedMemoryOnly, .ignoredStaleAttempt, .noCandidate:
                    attempt.staged.remove(slot)
                }
            }
            guard isCurrent(attempt), attempt.phase == .finalizingCredentials else { return }
            attempt.credentialsFinalized = true

        case .tunnelUp(let interfaceName):
            guard attempt.phase == .finalizingCredentials, attempt.credentialsFinalized else { return }
            connectionDetails.interfaceName = interfaceName
            publishDetails()
            cancelConnectTimer(attempt)
            publishConnected(attempt)

        case .connected:
            guard attempt.phase == .finalizingCredentials, attempt.credentialsFinalized else { return }
            cancelConnectTimer(attempt)
            publishConnected(attempt)

        case .authenticationRejected:
            switch attempt.phase {
            case .connecting, .waitingForAuthentication(.engineChallenge), .finalizingCredentials:
                await end(attempt, .failure(.authenticationRejected))
            default:
                return
            }

        case .exited(let status):
            await end(attempt, .failure(.processExited(status: status)))

        case .metadataReceived(let metadata):
            connectionDetails.metadata = metadata
            connectionDetails.isReconnecting = false
            publishDetails()

        case .reconnecting:
            connectionDetails.isReconnecting = true
            publishDetails()

        case .diagnosticsUpdated(let diagnostics):
            connectionDetails.diagnostics = diagnostics.lines
            connectionDetails.diagnosticSources = diagnostics
            publishDetails()

        #if ZEOVPN_ROUTE_SLICE
        case .networkReported(let report):
            connectionDetails.network = report
            publishDetails()

        case .namesAnswerReported(let answer):
            connectionDetails.namesAnswer = answer
            publishDetails()
        #endif

        case .exclusionUnreadable(let range):
            await end(attempt, .failure(.exclusionUnreadable(range: range)))

        case .failed(let reason):
            await end(attempt, .failure(RuntimeFailureCause(reason)))
        }
    }

    private func streamEnded(sessionAttempt: AttemptID) async {
        guard let attempt = current, attempt.id == sessionAttempt else { return }
        await end(attempt, .failure(.engineCrashed))
    }

    private func publishConnected(_ attempt: Attempt) {
        if attempt.connectedFor == nil { attempt.connectedFor = Self.stopwatch(dependencies.clock) }
        if attempt.warnings.isEmpty {
            attempt.phase = .connected
            publish(.connected(attempt.id))
        } else {
            attempt.phase = .connectedWithPersistenceWarning
            publish(.connectedWithPersistenceWarning(attempt.id, slots: attempt.warnings))
        }
    }

    /// The time since this call, on `clock`.
    private static func stopwatch<C: Clock>(_ clock: C) -> @Sendable () -> Duration where C.Duration == Duration {
        let start = clock.now
        return { start.duration(to: clock.now) }
    }

    // MARK: Timeouts

    private func startConnectTimer(_ attempt: Attempt) {
        attempt.timer?.cancel()
        attempt.timerGeneration += 1
        let generation = attempt.timerGeneration
        let attemptID = attempt.id
        let clock = dependencies.clock
        let timeout = dependencies.timeouts.connect
        attempt.timer = Task { [weak self] in
            do {
                try await clock.sleep(for: timeout)
            } catch {
                return
            }
            await self?.connectDeadlinePassed(attemptID: attemptID, generation: generation)
        }
    }

    private func cancelConnectTimer(_ attempt: Attempt) {
        attempt.timerGeneration += 1
        attempt.timer?.cancel()
        attempt.timer = nil
    }

    private func connectDeadlinePassed(attemptID: AttemptID, generation: Int) async {
        guard let attempt = current, attempt.id == attemptID, attempt.timerGeneration == generation else { return }
        switch attempt.phase {
        case .connecting, .finalizingCredentials:
            await end(attempt, .failure(.timedOut(.connecting)))
        case .waitingForAuthentication, .waitingForCredentialAccess, .connected, .connectedWithPersistenceWarning:
            return
        }
    }

    /// Stops the session, bounded by the disconnect timeout. Returns false when
    /// the deadline passed first.
    private func stopWithinDeadline(_ session: any EngineSession, cancelPromptID: ChallengePromptID?) async -> Bool {
        let clock = dependencies.clock
        let timeout = dependencies.timeouts.disconnect
        return await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let once = ResumeOnce(continuation)
            let deadline = Task {
                do {
                    try await clock.sleep(for: timeout)
                } catch {
                    return
                }
                once.resume(false)
            }
            once.onResume { deadline.cancel() }
            Task {
                if let cancelPromptID { await session.cancelChallenge(promptID: cancelPromptID) }
                await session.stop()
                once.resume(true)
            }
        }
    }

    // MARK: Attempt end

    /// Ends an attempt: stop the engine, discard every staged candidate, drop
    /// secrets (unless a start is in flight: the post-start wipe then empties
    /// the box when `start` returns, so a start that never returns keeps it),
    /// release the lease. It starts nothing: the end report lets the app decide
    /// whether another attempt follows.
    private func end(_ attempt: Attempt, _ reason: EndReason, cancelPromptID: ChallengePromptID? = nil) async {
        guard current === attempt else { return }
        let connectedFor = attempt.connectedFor?()
        current = nil
        connectionDetails = .empty
        publishDetails()
        tearingDown = true
        tearingDownAttempt = attempt.id
        cancelConnectTimer(attempt)
        publish(.disconnecting(attempt.id))

        var cause: RuntimeFailureCause?
        if case .failure(let failure) = reason { cause = failure }

        var stopped = true
        if let session = attempt.session {
            stopped = await stopWithinDeadline(session, cancelPromptID: cancelPromptID)
            if !stopped, cause == nil { cause = .timedOut(.disconnecting) }
        }
        attempt.consumer?.cancel()

        for slot in attempt.staged.sorted(by: { $0.rawValue < $1.rawValue }) {
            await credentialStore.discardCandidate(profileID: profileID, slotID: slot, attemptID: attempt.id)
        }
        attempt.staged.removeAll()
        attempt.warnings.removeAll()
        // The engine reads the box off this actor during `start`; wiping here
        // would race it. The post-start wipe in `advance` runs when it returns.
        if !attempt.starting {
            attempt.secrets.wipe()
        }

        #if ZEOVPN_ROUTE_SLICE
        let heldOperation: OperationID? = if case .held(let held) = attempt.lease { held.operationID } else { nil }
        #endif
        var pending = await releaseLease(attempt, recoverInFlightCreate: cause == .timedOut(.connecting))
        if pending == nil, let owed = attempt.owedCleanup {
            pending = CleanupSummary(scope: .leaseRelease, retryable: owed.isRetryable, failures: [.helper(owed)])
        }
        #if ZEOVPN_ROUTE_SLICE
        // Read without waiting: the stop above may have timed out.
        if let snapshot = attempt.session?.networkSnapshot, snapshot.engineStartSent {
            // A start needs a held lease, so no pending cleanup means its
            // removal was confirmed.
            connectionDetails.endedNetwork = EndedNetworkSummary(attemptID: attempt.id, report: snapshot.report,
                                                                 cleanupConfirmed: pending == nil)
            endedNetworkOperation = pending == nil ? nil : heldOperation.map { (attempt.id, $0) }
            publishDetails()
        }
        #endif

        // Owed cleanup outranks the failure cause (PRD "cleanup pending").
        let final: ProfileRuntimeState
        if let pending {
            final = .cleanupPending(pending)
        } else if let cause {
            final = .failed(cause)
        } else {
            final = .disconnected
        }
        tearingDown = false
        tearingDownAttempt = nil
        if deleting {
            // Deletion owns the next state unless it is abandoned.
            deferredFinalState = final
        } else {
            publish(final)
        }
        let waiters = teardownWaiters
        teardownWaiters.removeAll()
        for waiter in waiters { waiter.resume() }

        reportEnd(
            attempt.id, cause: cause, connectedFor: connectedFor,
            released: pending == nil && stopped && !attempt.leaseWorkOpen
        )
    }

    /// Sends the attempt's one end report, after its final state. Cleanup is
    /// confirmed only when this attempt released everything and the ledger
    /// lists no intent of this profile. The ledger is read in its own task, so
    /// a disconnect or deletion never waits for it.
    private func reportEnd(_ attemptID: AttemptID, cause: RuntimeFailureCause?, connectedFor: Duration?, released: Bool) {
        guard let observer = dependencies.attemptEndObserver else { return }
        let (profileID, dependencies) = (self.profileID, self.dependencies)
        Task {
            var confirmed = false
            if released {
                await dependencies.beforeEndLedgerRead?()
                if let intents = try? await dependencies.profileStore.leaseIntents() {
                    confirmed = !intents.contains { $0.profileID == profileID }
                }
            }
            observer(profileID, AttemptEndReport(
                attemptID: attemptID, cause: cause, connectedFor: connectedFor,
                cleanup: confirmed ? .confirmed : .unconfirmed
            ))
        }
    }

    private func waitForTeardown() async {
        guard tearingDown else { return }
        await withCheckedContinuation { teardownWaiters.append($0) }
    }

    // MARK: Leases

    /// Creates the attempt's lease with a write-ahead intent. Returns true with
    /// the capability held in memory; otherwise the attempt has ended or is no
    /// longer current.
    private func acquireLease(_ attempt: Attempt) async -> Bool {
        // One failing profile must not exhaust the shared intent ledger: its
        // own outstanding intents are recovered first, and a new intent is
        // recorded only when they are confirmed gone.
        if let failure = await recoverOwnOutstandingIntents() {
            guard isCurrent(attempt) else { return false }
            attempt.owedCleanup = CleanupFailureCode(failure)
            await end(attempt, .failure(.helperDenied(.helper(failure))))
            return false
        }
        guard isCurrent(attempt), attempt.phase == .connecting else { return false }

        var lastFailure = HelperFailure.unavailable
        for _ in 0..<2 {
            // A fresh operation ID per create TRY: a reused ID after remove or
            // recover returns `conflict`.
            let operationID = OperationID()
            guard let reference = operationID.reference else { continue }
            activeOperations.insert(operationID)
            attempt.leaseWorkOpen = true
            do {
                try await profileStore.recordLeaseIntent(profileID: profileID, operation: reference)
            } catch {
                activeOperations.remove(operationID)
                guard isCurrent(attempt) else { return false }
                await end(attempt, .failure(.helperDenied(.leaseIntentNotRecorded)))
                return false
            }
            guard isCurrent(attempt), attempt.phase == .connecting else {
                await clearIntent(operationID)
                return false
            }

            attempt.lease = .creating(operationID)
            let outcome = await helper.leaseCreate(profileID: profileID, operationID: operationID)
            guard isCurrent(attempt), case .creating(let pendingID) = attempt.lease, pendingID == operationID else {
                await compensate(outcome, operationID: operationID)
                return false
            }

            switch consume outcome {
            case .created(let leaseID, let capability):
                attempt.lease = .held(
                    HeldLease(
                        profileID: profileID,
                        leaseID: leaseID,
                        operationID: operationID,
                        attemptID: attempt.id,
                        capability: capability,
                        service: dependencies.engineService
                    )
                )
                attempt.leaseWorkOpen = false
                return true
            case .alreadyCreated:
                // The operation was applied but its capability is gone.
                lastFailure = .protocolError(.conflict)
            case .failed(let failure):
                lastFailure = failure
                if !failure.mayHaveBeenApplied {
                    // A refused create holds no lease; recover only to clear the
                    // intent under the "clear after confirmed gone" rule.
                    attempt.lease = .none
                    let recovered = await recover(operationID)
                    guard isCurrent(attempt) else { return false }
                    if case .failed(let recoverFailure) = recovered {
                        attempt.owedCleanup = CleanupFailureCode(recoverFailure)
                    } else {
                        attempt.leaseWorkOpen = false
                    }
                    await end(attempt, .failure(.helperDenied(.helper(failure))))
                    return false
                }
            }

            // Possibly a lost reply: recover by operation ID, then retry once
            // with a new operation ID.
            let recovered = await recover(operationID)
            guard isCurrent(attempt), case .creating(let stillPending) = attempt.lease, stillPending == operationID else {
                return false
            }
            attempt.lease = .none
            if case .failed(let failure) = recovered {
                attempt.owedCleanup = CleanupFailureCode(failure)
                await end(attempt, .failure(.helperDenied(.helper(failure))))
                return false
            }
            attempt.leaseWorkOpen = false
        }
        guard isCurrent(attempt) else { return false }
        await end(attempt, .failure(.helperDenied(.helper(lastFailure))))
        return false
    }

    /// A create reply that arrived after its attempt ended: release what it made.
    private func compensate(_ outcome: consuming LeaseCreateOutcome, operationID: OperationID) async {
        let result: LeaseReleaseOutcome
        switch consume outcome {
        case .created(let leaseID, let capability):
            var removed = await helper.leaseRemove(profileID: profileID, leaseID: leaseID, capability: capability)
            if removed == .failed(.protocolError(.notFound)) {
                removed = await helper.leaseRecover(profileID: profileID, operationID: operationID)
            }
            result = removed
            if removed.isConfirmedGone { await clearIntent(operationID) }
            activeOperations.remove(operationID)
        case .alreadyCreated:
            result = await recover(operationID)
        case .failed:
            result = await recover(operationID)
        }
        if case .failed(let failure) = result, current == nil, !tearingDown, !deleting {
            let code = CleanupFailureCode(failure)
            publish(.cleanupPending(CleanupSummary(scope: .leaseRelease, retryable: code.isRetryable, failures: [.helper(code)])))
        }
    }

    /// Releases the attempt's lease (D5.7). Returns a summary when cleanup is
    /// still owed; the intent stays in the ledger until confirmed gone.
    private func releaseLease(_ attempt: Attempt, recoverInFlightCreate: Bool) async -> CleanupSummary? {
        let slot = attempt.lease
        attempt.lease = .none
        let outcome: LeaseReleaseOutcome
        switch slot {
        case .none:
            return nil
        case .creating(let operationID):
            // The pending create's continuation compensates when it returns. A
            // connect timeout treats the create as a lost reply and recovers now.
            guard recoverInFlightCreate else {
                // The create was sent, so the operation no longer needs guarding
                // from recover-by-ID: if the helper never replies, explicit
                // retry, startup, or the next connect can still recover it. A
                // late reply stays safe because a recovered ID answers conflict.
                activeOperations.remove(operationID)
                return nil
            }
            outcome = await recover(operationID)
        case .held(let held):
            if let capability = held.takeCapability() {
                var removed = await helper.leaseRemove(profileID: profileID, leaseID: held.leaseID, capability: capability)
                if removed == .failed(.protocolError(.notFound)) {
                    // After a helper restart every capability is unknown.
                    removed = await helper.leaseRecover(profileID: profileID, operationID: held.operationID)
                }
                outcome = removed
                if removed.isConfirmedGone { await clearIntent(held.operationID) }
                activeOperations.remove(held.operationID)
            } else {
                outcome = await recover(held.operationID)
            }
        }
        guard case .failed(let failure) = outcome else { return nil }
        let code = CleanupFailureCode(failure)
        return CleanupSummary(scope: .leaseRelease, retryable: code.isRetryable, failures: [.helper(code)])
    }

    /// Recovers one operation by ID, clearing its intent when confirmed gone.
    /// The operation stops being active either way: its intent, if kept, is
    /// now owned by explicit retry and startup recovery.
    private func recover(_ operationID: OperationID) async -> LeaseReleaseOutcome {
        let outcome = await helper.leaseRecover(profileID: profileID, operationID: operationID)
        if outcome.isConfirmedGone { await clearIntent(operationID) }
        activeOperations.remove(operationID)
        return outcome
    }

    /// Recovers this profile's ledger intents that no active attempt owns.
    /// Returns the first failure, or nil when every one is confirmed gone. A
    /// ledger that cannot be read returns nil: the write-ahead record then
    /// fails the same way and reports it.
    private func recoverOwnOutstandingIntents() async -> HelperFailure? {
        let intents: [LeaseIntent]
        do {
            intents = try await profileStore.leaseIntents()
        } catch {
            return nil
        }
        var failed: [(operation: OperationID, failure: HelperFailure)] = []
        for intent in intents where intent.profileID == profileID {
            guard let operationID = intent.operation.operationID, !activeOperations.contains(operationID) else {
                continue
            }
            activeOperations.insert(operationID)
            if case .failed(let failure) = await recover(operationID) { failed.append((operationID, failure)) }
        }
        // An overlapping retry can have released one of them meanwhile.
        return failed.first { !releasedOperations.contains($0.operation) }?.failure
    }

    private func clearIntent(_ operationID: OperationID) async {
        activeOperations.remove(operationID)
        releasedOperations.insert(operationID)
        guard let reference = operationID.reference else { return }
        // A failed clear leaves an intent whose later recover is idempotent.
        try? await profileStore.clearLeaseIntent(profileID: profileID, operation: reference)
    }

    // MARK: Cleanup

    /// Recovers ledger intents this runtime does not own (orphans from a crash
    /// or a failed release). Returns the still-owed summary, if any.
    ///
    /// Two calls can ask for the same lease at once, which the helper allows.
    /// One that fails after the other succeeded owes nothing any more, so
    /// failures of released operations do not count.
    func recoverOrphanedIntents(_ intents: [LeaseIntent]) async -> CleanupSummary? {
        var failed: [(operation: OperationID, code: CleanupFailureCode)] = []
        for intent in intents where intent.profileID == profileID {
            guard let operationID = intent.operation.operationID, !activeOperations.contains(operationID) else {
                continue
            }
            let outcome = await helper.leaseRecover(profileID: profileID, operationID: operationID)
            switch outcome {
            case .removed, .alreadyAbsent:
                releasedOperations.insert(operationID)
                try? await profileStore.clearLeaseIntent(profileID: profileID, operation: intent.operation)
                #if ZEOVPN_ROUTE_SLICE
                confirmEndedNetworkCleanup(operationID)
                #endif
            case .failed(let failure):
                failed.append((operationID, CleanupFailureCode(failure)))
            }
        }
        // Nothing suspends from here to the publish, so no success of another
        // call can be missed in between.
        failed.removeAll { releasedOperations.contains($0.operation) }
        let summary = failed.isEmpty ? nil : CleanupSummary(
            scope: .leaseRelease, retryable: failed.allSatisfy { $0.code.isRetryable }, failures: failed.map { .helper($0.code) }
        )
        if current == nil, !tearingDown, !deleting {
            if let summary {
                publish(.cleanupPending(summary))
            } else if case .cleanupPending = state {
                publish(.disconnected)
            }
        }
        return summary
    }

    /// A guarded quit's commit: in this one actor job, the state must still
    /// be `expected` waiting for an engine challenge with no deletion, and
    /// then the gate is marked quitting, so the attempt cannot move on
    /// between the check and the mark. `stillWanted` is asked in the same
    /// job, right before the mark: a caller that stopped waiting gets no quit.
    func commitQuit(
        expected: AttemptID, holding token: HelperRemovalToken, stillWanted: @Sendable () -> Bool
    ) -> GuardedQuitCommit {
        guard !deleting, case .waitingForAuthentication(expected, .engineChallenge) = state else { return .staleAttempt }
        guard stillWanted() else { return .withdrawn }
        return dependencies.removalGate.markQuitting(holding: token) ? .accepted : .busy
    }

    /// Sets the deletion gate and ends any active attempt, awaiting its full
    /// teardown including the owned lease release.
    func beginDeletion() async {
        deleting = true
        if let attempt = current {
            await end(attempt, .failure(.userCancelled))
        } else {
            await waitForTeardown()
        }
    }

    /// Lifts the gate when deletion could not be recorded; the profile stays
    /// and shows the final state of the attempt the deletion ended.
    func abandonDeletion() {
        deleting = false
        if let final = deferredFinalState {
            deferredFinalState = nil
            publish(final)
        }
    }

    /// Drives the profile's cleanup entry. Returns true when it finished.
    func driveDeletion(_ entry: CleanupEntry, includingPermanentFailures: Bool) async -> Bool {
        deleting = true
        deferredFinalState = nil
        if let summary = await cleanupDriver.drive(entry, includingPermanentFailures: includingPermanentFailures) {
            publish(.cleanupPending(summary))
            return false
        }
        publish(.disconnected)
        return true
    }

    // MARK: Helpers

    #if ZEOVPN_ROUTE_SLICE
    /// Confirms the ended summary's cleanup when this removal is its lease's,
    /// and the summary is still that attempt's (never a newer attempt's).
    private func confirmEndedNetworkCleanup(_ operationID: OperationID) {
        guard let owed = endedNetworkOperation, owed.operationID == operationID,
              connectionDetails.endedNetwork?.attemptID == owed.attemptID else { return }
        endedNetworkOperation = nil
        connectionDetails.endedNetwork?.cleanupConfirmed = true
        publishDetails()
    }
    #endif

    private func publishDetails() {
        dependencies.detailsObserver?(profileID, connectionDetails)
    }

    private func isCurrent(_ attempt: Attempt) -> Bool {
        current === attempt
    }

    private func publish(_ next: ProfileRuntimeState) {
        state = next
        dependencies.observer?(profileID, next)
    }

    private static func status(_ error: CredentialStoreError) -> Int32 {
        switch error {
        case .keychainFailure(let status): return status
        case .interactionNotAllowed: return errSecInteractionNotAllowed
        case .itemNotFound: return errSecItemNotFound
        case .duplicateItem: return errSecDuplicateItem
        case .persistenceForbidden: return errSecParam
        }
    }

    private static func stagingError(_ error: any Error) -> RuntimeError {
        guard let error = error as? CredentialStoreError else {
            return .credentialStore(status: errSecInternalError)
        }
        switch error {
        case .persistenceForbidden: return .persistenceForbidden
        case .keychainFailure, .interactionNotAllowed, .itemNotFound, .duplicateItem:
            return .credentialStore(status: status(error))
        }
    }
}

/// Resumes a continuation exactly once from whichever racer finishes first.
private final class ResumeOnce<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Never>?
    private var onResumeAction: (@Sendable () -> Void)?

    init(_ continuation: CheckedContinuation<Value, Never>) {
        self.continuation = continuation
    }

    func onResume(_ action: @escaping @Sendable () -> Void) {
        let runNow: Bool = lock.withLock {
            if continuation == nil { return true }
            onResumeAction = action
            return false
        }
        if runNow { action() }
    }

    func resume(_ value: Value) {
        let (pending, action) = lock.withLock {
            defer {
                continuation = nil
                onResumeAction = nil
            }
            return (continuation, onResumeAction)
        }
        guard let pending else { return }
        action?()
        pending.resume(returning: value)
    }
}
