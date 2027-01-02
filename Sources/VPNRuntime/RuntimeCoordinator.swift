import CredentialStore
import PrivilegedIPC
import ProfileStore
import VPNCore

/// Receives every state a profile runtime emits, in order per profile.
public typealias RuntimeStateObserver = @Sendable (ProfileID, ProfileRuntimeState) -> Void

/// Routes runtime requests to one independent runtime per profile, keyed by
/// ``VPNCore/ProfileID``. It owns the shared stores, the helper lease service,
/// the adapter registry, and the clock; it holds no per-attempt state.
public actor RuntimeCoordinator {
    private let profileStore: ProfileStore
    private let adapters: EngineAdapterRegistry
    private let dependencies: RuntimeDependencies
    private var runtimes: [ProfileID: ProfileRuntime] = [:]

    public init(
        profileStore: ProfileStore,
        credentialStore: CredentialStore,
        helper: any HelperLeaseService,
        engineService: any HelperEngineService = UnavailableHelperEngineService(),
        adapters: EngineAdapterRegistry = .none,
        clock: any Clock<Duration> = ContinuousClock(),
        timeouts: RuntimeTimeouts = .default,
        takeBackApproval: @escaping @Sendable (ProfileID) async -> Bool = { _ in true },
        observer: RuntimeStateObserver? = nil,
        detailsObserver: RuntimeDetailsObserver? = nil,
        attemptEndObserver: RuntimeAttemptEndObserver? = nil
    ) {
        self.init(
            dependencies: RuntimeDependencies(
                profileStore: profileStore,
                credentialStore: credentialStore,
                helper: helper,
                engineService: engineService,
                clock: clock,
                timeouts: timeouts,
                takeBackApproval: takeBackApproval,
                observer: observer,
                detailsObserver: detailsObserver,
                attemptEndObserver: attemptEndObserver
            ),
            adapters: adapters
        )
    }

    init(dependencies: RuntimeDependencies, adapters: EngineAdapterRegistry) {
        profileStore = dependencies.profileStore
        self.adapters = adapters
        self.dependencies = dependencies
    }

    // MARK: Queries

    /// Whether the profile's backend has an installed adapter.
    public func availability(profileID: ProfileID) async throws -> EngineAvailability {
        adapters.availability(for: try await liveProfile(profileID).backend)
    }

    /// What the profile signs in with now; nil when no adapter is installed or
    /// the profile is incomplete.
    public func signIn(profileID: ProfileID) async throws -> EngineSignIn? {
        let profile = try await liveProfile(profileID)
        return await adapters.adapter(for: profile.backend)?.signIn(for: profile)
    }

    /// The adapter-declared slots for the profile; empty when no adapter is
    /// installed.
    public func credentialSlots(profileID: ProfileID) async throws -> [CredentialSlotDescriptor] {
        try await signIn(profileID: profileID)?.slots ?? []
    }

    /// The slots that may have a saved entry, also when the profile does not
    /// ask for them now or its settings cannot be read.
    public func savableSlots(profileID: ProfileID) async throws -> [CredentialSlotDescriptor] {
        let profile = try await liveProfile(profileID)
        return adapters.adapter(for: profile.backend)?.credentialSlots(for: profile).filter { $0.persistencePolicy == .allowed } ?? []
    }

    /// Nil means no adapter; an installed adapter distinguishes ready profiles
    /// from ones whose backend settings have not been supplied yet.
    public func readiness(profileID: ProfileID) async throws -> EngineProfileReadiness? {
        let profile = try await liveProfile(profileID)
        return await adapters.adapter(for: profile.backend)?.readiness(for: profile)
    }

    public func connectionDetails(profileID: ProfileID) async -> RuntimeConnectionDetails {
        guard let runtime = runtimes[profileID] else { return .empty }
        return await runtime.connectionDetails
    }

    public func state(of profileID: ProfileID) async -> ProfileRuntimeState {
        guard let runtime = runtimes[profileID] else { return .disconnected }
        return await runtime.state
    }

    // MARK: Helper removal

    /// Refuses every new attempt until ``endHelperRemoval(_:)`` with the
    /// returned token, then reports the profiles that still have one. Once
    /// this returns, no profile outside the list can gain an attempt: each
    /// runtime checks the gate in the same actor job that makes an attempt
    /// current. The caller must end the removal on every path.
    ///
    /// The gate has one owner: while another removal holds it, this returns
    /// nil and changes nothing.
    public func beginHelperRemoval() async -> (token: HelperRemovalToken, active: [ProfileID])? {
        guard let token = dependencies.removalGate.close() else { return nil }
        var active: [ProfileID] = []
        for (id, runtime) in runtimes {
            await dependencies.beforeRemovalScanQuery?(id)
            if await runtime.hasAttempt { active.append(id) }
        }
        return (token, active)
    }

    /// Whether a removal holds the gate.
    var helperRemovalGateClosed: Bool {
        dependencies.removalGate.isClosed
    }

    /// Allows new attempts again, unless a later removal has closed the gate
    /// since `token` was issued.
    public func endHelperRemoval(_ token: HelperRemovalToken) {
        dependencies.removalGate.open(token)
    }

    // MARK: Quit

    /// Refuses every new attempt from now on (an accepted quit). Admission
    /// never reopens, whatever hold is released later.
    public nonisolated func markQuitting() {
        dependencies.removalGate.markQuitting()
    }

    /// Closes the admission gate, then checks the runtimes' own states: the
    /// app may quit only if `expected` is the one attempt any profile has,
    /// waiting for an engine's sign-in challenge, and every other profile is
    /// disconnected or failed, with no cleanup owed and no deletion. On
    /// `ready` the gate stays held; the caller then either commits with
    /// ``commitGuardedQuit(_:)`` or releases with ``endGuardedQuit(_:)``. On
    /// any other verdict the gate is already released.
    public func beginGuardedQuit(expected: AttemptID) async -> GuardedQuitScan {
        guard let token = dependencies.removalGate.close(for: .quitScan) else { return .busy }
        // Read the matched attempt again last: the scan awaited, and the
        // gate stops only new attempts, not this one moving on.
        guard let match = await guardedQuitMatch(expected),
              let runtime = runtimes[match],
              case .waitingForAuthentication(expected, .engineChallenge) = await runtime.state,
              await !runtime.deleting
        else {
            dependencies.removalGate.open(token)
            return .staleAttempt
        }
        return .ready(GuardedQuitHold(token: token, profileID: match, expected: expected))
    }

    /// Commits the quit `hold` was checked for, after checking everything
    /// again: every other profile still disconnected or failed with no
    /// deletion, then, in one job of the matched profile's own runtime, its
    /// state still `expected` waiting for an engine challenge and the app
    /// marked as quitting, so that attempt cannot move on between the check
    /// and the mark. `stillWanted` is asked in that same job, right before
    /// the mark; false is `withdrawn`. On `accepted` admission is refused for
    /// good and the gate is never released. On `staleAttempt` and `withdrawn`
    /// the hold is released (admission reopens unless the app is quitting by
    /// then). `busy` when the hold no
    /// longer owns the gate or another quit already marked the app.
    ///
    /// The other profiles are read before the commit job, so one of them can
    /// still start a deletion or a cleanup retry in between; neither starts
    /// an attempt (the gate is held), and both resume from the cleanup
    /// records at the next launch. A caller that stops waiting after the
    /// mark still quits the app; its own answer then does not confirm it.
    public func commitGuardedQuit(
        _ hold: GuardedQuitHold, stillWanted: @escaping @Sendable () -> Bool = { true }
    ) async -> GuardedQuitCommit {
        guard dependencies.removalGate.isHeld(by: hold.token) else { return .busy }
        guard await guardedQuitMatch(hold.expected) == hold.profileID, let runtime = runtimes[hold.profileID] else {
            dependencies.removalGate.open(hold.token)
            return .staleAttempt
        }
        let commit = await runtime.commitQuit(expected: hold.expected, holding: hold.token, stillWanted: stillWanted)
        if commit == .staleAttempt || commit == .withdrawn { dependencies.removalGate.open(hold.token) }
        return commit
    }

    /// Releases a guarded quit's hold without quitting. Admission reopens
    /// only if the app is not quitting by then.
    public nonisolated func endGuardedQuit(_ hold: GuardedQuitHold) {
        dependencies.removalGate.open(hold.token)
    }

    /// The profile whose runtime has `expected` waiting for an engine
    /// challenge, when every other runtime is disconnected or failed and none
    /// is being deleted; nil otherwise.
    private func guardedQuitMatch(_ expected: AttemptID) async -> ProfileID? {
        var match: ProfileID?
        for (id, runtime) in runtimes {
            await dependencies.beforeRemovalScanQuery?(id)
            let state = await runtime.state
            let deleting = await runtime.deleting
            if !deleting, case .waitingForAuthentication(expected, .engineChallenge) = state, match == nil {
                match = id
                continue
            }
            switch state {
            case .disconnected, .failed:
                if !deleting { continue }
            default:
                break
            }
            return nil
        }
        return match
    }

    // MARK: Attempt lifecycle

    /// Starts a new attempt. Slots in `promptingFor` skip the saved value and
    /// prompt for a replacement (after an authentication rejection).
    ///
    /// With no adapter for the backend this throws `backendNotInstalled`, and
    /// for a profile its adapter reports incomplete `profileIncomplete`, both
    /// before any CredentialStore or helper call.
    ///
    /// `attemptID` names the attempt this call creates, so a caller can
    /// follow it before the call returns; a fresh one by default.
    ///
    /// `stillWanted` is asked in the same step that makes the attempt
    /// current; false throws `startWithdrawn` and no attempt exists. With
    /// `refusingOwedCleanup` that step also throws `cleanupOwed` while an
    /// earlier lease is still to be cleaned up.
    ///
    /// With `expecting`, a stored profile that differs from it in more than
    /// the name throws `settingsChanged`, and no attempt exists. The profile
    /// compared is the one the attempt would use.
    @discardableResult
    public func connect(
        profileID: ProfileID, promptingFor: Set<CredentialSlotID> = [], attemptID: AttemptID = AttemptID(),
        refusingOwedCleanup: Bool = false, expecting expected: VPNProfile? = nil,
        stillWanted: @escaping @Sendable () -> Bool = { true }
    ) async throws -> AttemptID {
        // Defence in depth that returns the typed error before any store read.
        // The load-bearing gate is ProfileRuntime.connect's own check, which
        // also covers a connect that reaches the runtime mid-deletion.
        if let runtime = runtimes[profileID], await runtime.deleting {
            throw RuntimeError.profileDeletionInProgress
        }
        let checked = try await liveProfile(profileID)
        if let expected, !checked.hasSameSettings(as: expected) { throw RuntimeError.settingsChanged }
        guard let adapter = adapters.adapter(for: checked.backend) else {
            throw RuntimeError.backendNotInstalled(checked.backend)
        }
        let readiness = await adapter.readiness(for: checked)
        let signIn = await adapter.signIn(for: checked)
        // The check may have taken a while. Its answer, and the attempt, are
        // only for the profile that was checked.
        let profile = try await liveProfile(profileID)
        guard profile.hasSameSettings(as: checked) else { throw RuntimeError.settingsChanged }
        guard readiness == .ready, let signIn else { throw RuntimeError.profileIncomplete }
        return try await runtime(for: profileID).connect(
            profile: profile, adapter: adapter, signIn: signIn, promptingFor: promptingFor, attemptID: attemptID,
            refusingOwedCleanup: refusingOwedCleanup, stillWanted: stillWanted
        )
    }

    /// Holds the attempt's credential prompt while `submit` answers it, and
    /// gives it back however that ends, also when the caller is cancelled.
    /// `displayed` names every slot the user was shown. Meanwhile no other
    /// submission is accepted. Throws without calling `submit` when the prompt
    /// is another one by now or already being answered, or the caller is
    /// already cancelled.
    public func answeringPrompt<Value: Sendable>(
        profileID: ProfileID,
        attemptID: AttemptID,
        displayed: Set<CredentialSlotID>,
        submit: @Sendable (PromptClaim) async throws -> Value
    ) async throws -> Value {
        let claim = try await claimPrompt(profileID: profileID, attemptID: attemptID, displayed: displayed)
        do {
            // The caller may have been cancelled while it waited for the claim.
            try Task.checkCancellation()
            let result = try await submit(claim)
            await releasePrompt(profileID: profileID, attemptID: attemptID, claim: claim)
            return result
        } catch {
            await releasePrompt(profileID: profileID, attemptID: attemptID, claim: claim)
            throw error
        }
    }

    /// Only for ``answeringPrompt(profileID:attemptID:displayed:submit:)`` and
    /// tests: a claim nobody gives back blocks the prompt.
    func claimPrompt(
        profileID: ProfileID,
        attemptID: AttemptID,
        displayed: Set<CredentialSlotID>
    ) async throws -> PromptClaim {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        return try await runtime.claimPrompt(attemptID: attemptID, displayed: displayed)
    }

    func releasePrompt(profileID: ProfileID, attemptID: AttemptID, claim: PromptClaim) async {
        await runtimes[profileID]?.releasePrompt(attemptID: attemptID, claim: claim)
    }

    /// Ends the attempt (`failed(.userCancelled)`) only while it waits for the
    /// user's credentials; otherwise throws and leaves it alone.
    public func cancelCredentialPrompt(profileID: ProfileID, attemptID: AttemptID) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.cancelCredentialPrompt(attemptID: attemptID)
    }

    /// Supplies a secret for a prompted slot of the current attempt. With
    /// `remember` on, the value is staged as a replacement candidate that only
    /// this attempt's authentication success may commit. While the prompt is
    /// claimed, only the holder's `claim` is accepted.
    public func submitCredential(
        profileID: ProfileID,
        attemptID: AttemptID,
        slotID: CredentialSlotID,
        secret: consuming SecretBytes,
        remember: Bool,
        claim: PromptClaim? = nil
    ) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.submitCredential(attemptID: attemptID, slotID: slotID, secret: secret, remember: remember, claim: claim)
    }

    /// Delivers the user's answers to the named prompt of the current attempt.
    /// The response is consumed and wiped whatever the outcome.
    public func submitChallengeResponse(
        profileID: ProfileID,
        attemptID: AttemptID,
        promptID: ChallengePromptID,
        response: consuming ChallengeResponse
    ) async throws {
        guard let runtime = runtimes[profileID] else {
            _ = consume response
            throw RuntimeError.staleAttempt
        }
        try await runtime.submitChallengeResponse(attemptID: attemptID, promptID: promptID, response: response)
    }

    /// Abandons the named prompt of the current attempt.
    public func cancelChallenge(profileID: ProfileID, attemptID: AttemptID, promptID: ChallengePromptID) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.cancelChallenge(attemptID: attemptID, promptID: promptID)
    }

    /// Re-reads saved credentials after the Keychain unlocks.
    public func retryCredentialAccess(profileID: ProfileID, attemptID: AttemptID) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.retryCredentialAccess(attemptID: attemptID)
    }

    /// Retries persisting candidates that hit a persistence warning.
    public func retryCredentialPersistence(profileID: ProfileID, attemptID: AttemptID) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.retryCredentialPersistence(attemptID: attemptID)
    }

    /// Cancels an in-progress attempt (`failed(.userCancelled)`) or disconnects a
    /// connected one. Returns once the attempt has fully ended.
    public func disconnect(profileID: ProfileID) async {
        await runtimes[profileID]?.disconnect()
    }

    /// ``disconnect(profileID:)`` for a caller that names the attempt it
    /// means: throws ``RuntimeError/staleAttempt`` when another attempt (or
    /// none) is current, without touching it.
    public func disconnect(profileID: ProfileID, expectedAttempt: AttemptID) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.disconnect(expectedAttempt: expectedAttempt)
    }

    /// Asks for a new connection with the sign-in the attempt has, because its
    /// tunnel receives nothing any more. Whether the engine was told; false,
    /// too, when another attempt (or none) is current.
    @discardableResult
    public func reconnectFrozen(profileID: ProfileID, attemptID: AttemptID) async -> Bool {
        await runtimes[profileID]?.reconnectFrozen(attemptID) ?? false
    }

    /// Hands on the user's yes to the names that a connected attempt waits to
    /// use. `leaseReleased` when another attempt (or none) is current.
    public func approveNames(_ digest: DNSProposalDigest, answer: NamesAnswerID, profileID: ProfileID, attemptID: AttemptID) async -> EngineCallOutcome<DNSApproveResult> {
        await runtimes[profileID]?.approveNames(digest, answer: answer, attemptID: attemptID) ?? .leaseReleased
    }

    /// Ends a connection that receives nothing any more, as a lost one. Does
    /// nothing when another attempt (or none) is current.
    public func endFrozen(profileID: ProfileID, attemptID: AttemptID) async {
        await runtimes[profileID]?.endFrozen(attemptID)
    }

    // MARK: Cleanup

    /// Deletes a profile: gates new work, ends the active attempt and its owned
    /// cleanup, records the cleanup entry, and drives every step.
    ///
    /// A profile that already has a cleanup entry is not re-recorded (that would
    /// reset step statuses); its entry is driven again instead.
    public func deleteProfile(id: ProfileID) async throws {
        try await requireManifestReady()
        let existing = try await cleanupEntry(for: id)
        if existing == nil {
            // Also one that only a newer version can use: it can be deleted,
            // though nothing else here can be done with it.
            do {
                guard try await profileStore.existingProfileIDs().contains(id) else { throw RuntimeError.profileNotFound }
            } catch { throw Self.mapStore(error) }
        }

        let runtime = runtime(for: id)
        await runtime.beginDeletion()

        var entry = existing
        if entry == nil {
            do {
                let intents = try await profileStore.leaseIntents().filter { $0.profileID == id }
                let profile = try await profileStore.profile(id: id)
                let identity: ClientIdentityID?
                if case .openConnect(let settings)? = profile?.backendExtension { identity = settings.clientIdentityID }
                else { identity = nil }
                var steps = [CleanupStep.credentialSweep(slot: nil, status: .pending)]
                    + intents.map { CleanupStep.helperLeaseRecover(operation: $0.operation, status: .pending) }
                if let identity { steps.append(.removeClientIdentity(identity: identity, status: .pending)) }
                try await profileStore.deleteProfile(id: id, cleanupSteps: steps)
                entry = try await cleanupEntry(for: id)
            } catch let error as ProfileStoreError where error == .profilesFileChanged || error == .deletionNotTakenBack {
                // The profile stays in the file, so nothing of it may go now,
                // even if a record could not be taken back.
                await runtime.abandonDeletion()
                throw RuntimeError.profileStore(error)
            } catch {
                // The manifest is written before the catalog, so a later failure
                // may still have recorded the entry: proceed from it if present.
                // If that cannot be told, the store refuses new connections.
                do { entry = try await cleanupEntry(for: id) } catch {
                    await runtime.abandonDeletion()
                    throw error
                }
                if entry == nil {
                    await runtime.abandonDeletion()
                    throw Self.mapStore(error)
                }
            }
        }
        guard let entry else {
            await runtime.abandonDeletion()
            throw RuntimeError.profileNotFound
        }
        try await finish(entry, runtime: runtime)
        do { _ = try await profileStore.removeUnreferencedClientIdentities() }
        catch { throw Self.mapStore(error) }
    }

    /// Explicitly retries owed cleanup for one profile. Never loops. Steps that
    /// failed non-retryably are left as they are.
    public func retryCleanup(profileID: ProfileID) async throws {
        try await retryCleanup(profileID: profileID, includingPermanentFailures: false)
    }

    /// Explicitly retries owed cleanup for one profile. With
    /// `includingPermanentFailures`, steps that failed non-retryably are also
    /// run once more; this is only for a user who confirmed the retry. Never
    /// loops.
    ///
    /// Re-running a permanent failure is harmless because every step is an
    /// idempotent purge, forget, or recover-by-operation-ID call, and the
    /// helper itself refuses a recover whose operation belongs to another
    /// profile with `conflict`. That helper-side refusal, not the app's
    /// confirmation, is what keeps a re-run from touching another profile's
    /// lease.
    public func retryCleanup(profileID: ProfileID, includingPermanentFailures: Bool) async throws {
        try await requireManifestReady()
        if let entry = try await cleanupEntry(for: profileID) {
            try await finish(
                entry,
                runtime: runtime(for: profileID),
                includingPermanentFailures: includingPermanentFailures
            )
        }
        try await recoverUnreferenced(profileID, unlessDeleting: false)
    }

    /// Asks the helper once more to release a live profile's leases of earlier
    /// attempts, for a caller that no user asked. It leaves a deletion alone,
    /// also one that begins meanwhile. Never loops.
    public func recoverOwedLeases(profileID: ProfileID) async throws {
        try await requireManifestReady()
        try await recoverUnreferenced(profileID, unlessDeleting: true)
    }

    private func recoverUnreferenced(_ profileID: ProfileID, unlessDeleting: Bool) async throws {
        let intents = try await unreferencedIntents().filter { $0.profileID == profileID }
        guard !intents.isEmpty || runtimes[profileID] != nil else { return }
        _ = await runtime(for: profileID).recoverOrphanedIntents(intents, unlessDeleting: unlessDeleting)
        await dropIfIdle(profileID)
    }

    /// Startup resume: drives every cleanup entry (pending and retryable-failed
    /// steps; resuming from `cleanupEntries()`, never `pendingCleanups()`, so a
    /// retryable failure is retried), then recovers every lease intent that no
    /// remaining entry's `helperLeaseRecover` step references and no active
    /// attempt owns. That includes a stray intent of a tombstoned profile that
    /// its entry does not list.
    public func resumeCleanup() async throws {
        try await requireManifestReady()
        let entries: [CleanupEntry]
        do {
            entries = try await profileStore.cleanupEntries()
        } catch {
            throw Self.mapStore(error)
        }
        // A deletion that cannot go on yet must not leave another profile's
        // tunnel, routes and DNS behind.
        var refusal: (any Error)?
        for entry in entries {
            do { try await finish(entry, runtime: runtime(for: entry.profileID)) } catch { refusal = refusal ?? error }
        }

        let orphans = try await unreferencedIntents()
        var seen: [ProfileID] = []
        for intent in orphans where !seen.contains(intent.profileID) {
            seen.append(intent.profileID)
        }
        for profileID in seen {
            _ = await runtime(for: profileID).recoverOrphanedIntents(orphans)
            await dropIfIdle(profileID)
        }
        if let refusal { throw refusal }
        do { _ = try await profileStore.removeUnreferencedClientIdentities() }
        catch { throw Self.mapStore(error) }
    }

    // MARK: Internals

    private func runtime(for profileID: ProfileID) -> ProfileRuntime {
        if let existing = runtimes[profileID] { return existing }
        let created = ProfileRuntime(profileID: profileID, dependencies: dependencies)
        runtimes[profileID] = created
        return created
    }

    /// Removes nothing before the record of the deletion is durable: otherwise
    /// a power cut could bring the profile back without its credentials.
    private func finish(
        _ entry: CleanupEntry,
        runtime: ProfileRuntime,
        includingPermanentFailures: Bool = false
    ) async throws {
        do { try await profileStore.prepareCleanup() } catch { throw Self.mapStore(error) }
        if await runtime.driveDeletion(entry, includingPermanentFailures: includingPermanentFailures) {
            runtimes[entry.profileID] = nil
        }
    }

    /// Forgets a runtime that holds nothing, so a deleted or never-connected
    /// profile does not linger.
    private func dropIfIdle(_ profileID: ProfileID) async {
        guard let runtime = runtimes[profileID], await runtime.isIdle, await runtime.state == .disconnected else {
            return
        }
        runtimes[profileID] = nil
    }

    private func liveProfile(_ profileID: ProfileID) async throws -> VPNProfile {
        let profile: VPNProfile?
        do {
            profile = try await profileStore.profile(id: profileID)
        } catch {
            throw Self.mapStore(error)
        }
        guard let profile else { throw RuntimeError.profileNotFound }
        return profile
    }

    private func cleanupEntry(for profileID: ProfileID) async throws -> CleanupEntry? {
        do {
            return try await profileStore.cleanupEntries().first { $0.profileID == profileID }
        } catch {
            throw Self.mapStore(error)
        }
    }

    /// Ledger intents not referenced by a remaining entry's recover step (those
    /// are owned by the step). Active-attempt ownership is checked by the
    /// profile's runtime.
    private func unreferencedIntents() async throws -> [LeaseIntent] {
        let entries: [CleanupEntry]
        do {
            entries = try await profileStore.cleanupEntries()
        } catch {
            throw Self.mapStore(error)
        }
        var referenced: Set<OperationReference> = []
        for entry in entries {
            for step in entry.steps {
                if case .helperLeaseRecover(let operation, _) = step { referenced.insert(operation) }
            }
        }
        return try await ledger().filter { !referenced.contains($0.operation) }
    }

    private func ledger() async throws -> [LeaseIntent] {
        do {
            return try await profileStore.leaseIntents()
        } catch {
            throw Self.mapStore(error)
        }
    }

    /// A corrupt manifest refuses cleanup with a typed reason; it is never
    /// treated as "nothing to clean", and recovery actions stay with the user.
    private func requireManifestReady() async throws {
        if await profileStore.manifestState == .recovery {
            throw RuntimeError.cleanupUnavailable(.manifestRecovery)
        }
    }

    private static func mapStore(_ error: any Error) -> RuntimeError {
        if let runtimeError = error as? RuntimeError { return runtimeError }
        guard let storeError = error as? ProfileStoreError else {
            return .cleanupUnavailable(.profileStoreUnavailable)
        }
        switch storeError {
        case .manifestRecoveryRequired, .manifestCorrupt:
            return .cleanupUnavailable(.manifestRecovery)
        case .notLoaded, .recoveryRequired:
            return .cleanupUnavailable(.profileStoreUnavailable)
        case .profileNotFound:
            return .profileNotFound
        case .profileDeletionPending:
            return .profileDeletionInProgress
        case .profileChanged:
            return .settingsChanged
        case .notInRecovery, .backupUnavailable, .corruptOriginalUnretainable, .profileLimitExceeded, .profilesTooLarge, .cleanupRecordsFull,
             .duplicateProfileID, .ioFailure, .writeVerificationFailed, .writeOutcomeUnknown, .savedNotSynced, .leaseIntentLimitExceeded,
             .leaseIntentConflict, .madeWithNewerVersion, .profilesFileChanged, .deletionNotTakenBack:
            return .profileStore(storeError)
        }
    }
}

/// The admission gate held for a guarded quit; only the scan that closed it
/// can accept or release it.
public struct GuardedQuitHold: Equatable, Sendable {
    let token: HelperRemovalToken
    let profileID: ProfileID
    let expected: AttemptID
}

/// The verdict of ``RuntimeCoordinator/commitGuardedQuit(_:)``.
public enum GuardedQuitCommit: Equatable, Sendable {
    /// The app is quitting; admission is closed for good.
    case accepted
    /// The checked state changed since the scan; the hold is released.
    case staleAttempt
    /// The caller stopped waiting before the mark; the hold is released and
    /// the app keeps running.
    case withdrawn
    /// The hold no longer owns the gate, or another quit already marked the
    /// app as quitting.
    case busy
}

/// The verdict of ``RuntimeCoordinator/beginGuardedQuit(expected:)``.
public enum GuardedQuitScan: Equatable, Sendable {
    /// Another hold (a helper removal or another guarded quit) owns the
    /// gate, or the app is already quitting. Nothing was checked.
    case busy
    /// The expected attempt is not the only activity. The gate is released.
    case staleAttempt
    /// The app may quit; the gate is held.
    case ready(GuardedQuitHold)
}
