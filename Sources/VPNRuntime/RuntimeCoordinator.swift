import CredentialStore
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
        observer: RuntimeStateObserver? = nil,
        detailsObserver: RuntimeDetailsObserver? = nil
    ) {
        self.init(
            dependencies: RuntimeDependencies(
                profileStore: profileStore,
                credentialStore: credentialStore,
                helper: helper,
                engineService: engineService,
                clock: clock,
                timeouts: timeouts,
                observer: observer,
                detailsObserver: detailsObserver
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

    /// The adapter-declared slots for the profile; empty when no adapter is
    /// installed.
    public func credentialSlots(profileID: ProfileID) async throws -> [CredentialSlotDescriptor] {
        let profile = try await liveProfile(profileID)
        return adapters.adapter(for: profile.backend)?.credentialSlots(for: profile) ?? []
    }

    /// Nil means no adapter; an installed adapter distinguishes ready profiles
    /// from ones whose backend settings have not been supplied yet.
    public func readiness(profileID: ProfileID) async throws -> EngineProfileReadiness? {
        let profile = try await liveProfile(profileID)
        return adapters.adapter(for: profile.backend)?.readiness(for: profile)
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

    // MARK: Attempt lifecycle

    /// Starts a new attempt. Slots in `promptingFor` skip the saved value and
    /// prompt for a replacement (after an authentication rejection).
    ///
    /// With no adapter for the backend this throws `backendNotInstalled`, and
    /// for a profile its adapter reports incomplete `profileIncomplete`, both
    /// before any CredentialStore or helper call.
    @discardableResult
    /// `attemptID` names the attempt this call creates, so a caller can
    /// follow it before the call returns; a fresh one by default.
    public func connect(
        profileID: ProfileID, promptingFor: Set<CredentialSlotID> = [], attemptID: AttemptID = AttemptID()
    ) async throws -> AttemptID {
        // Defence in depth that returns the typed error before any store read.
        // The load-bearing gate is ProfileRuntime.connect's own check, which
        // also covers a connect that reaches the runtime mid-deletion.
        if let runtime = runtimes[profileID], await runtime.deleting {
            throw RuntimeError.profileDeletionInProgress
        }
        let profile = try await liveProfile(profileID)
        guard let adapter = adapters.adapter(for: profile.backend) else {
            throw RuntimeError.backendNotInstalled(profile.backend)
        }
        guard adapter.readiness(for: profile) == .ready else {
            throw RuntimeError.profileIncomplete
        }
        return try await runtime(for: profileID).connect(
            profile: profile, adapter: adapter, promptingFor: promptingFor, attemptID: attemptID
        )
    }

    /// Supplies a secret for a prompted slot of the current attempt. With
    /// `remember` on, the value is staged as a replacement candidate that only
    /// this attempt's authentication success may commit.
    public func submitCredential(
        profileID: ProfileID,
        attemptID: AttemptID,
        slotID: CredentialSlotID,
        secret: consuming SecretBytes,
        remember: Bool
    ) async throws {
        guard let runtime = runtimes[profileID] else { throw RuntimeError.staleAttempt }
        try await runtime.submitCredential(attemptID: attemptID, slotID: slotID, secret: secret, remember: remember)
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
            _ = try await liveProfile(id)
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
            } catch {
                // The manifest is written before the catalog, so a later failure
                // may still have recorded the entry: proceed from it if present.
                entry = try? await cleanupEntry(for: id)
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
        await finish(entry, runtime: runtime)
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
            await finish(
                entry,
                runtime: runtime(for: profileID),
                includingPermanentFailures: includingPermanentFailures
            )
        }
        let intents = try await unreferencedIntents().filter { $0.profileID == profileID }
        guard !intents.isEmpty || runtimes[profileID] != nil else { return }
        _ = await runtime(for: profileID).recoverOrphanedIntents(intents)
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
        for entry in entries {
            await finish(entry, runtime: runtime(for: entry.profileID))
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

    private func finish(
        _ entry: CleanupEntry,
        runtime: ProfileRuntime,
        includingPermanentFailures: Bool = false
    ) async {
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
        case .notInRecovery, .backupUnavailable, .corruptOriginalUnretainable, .profileLimitExceeded,
             .duplicateProfileID, .ioFailure, .writeVerificationFailed, .leaseIntentLimitExceeded,
             .leaseIntentConflict:
            return .profileStore(storeError)
        }
    }
}
