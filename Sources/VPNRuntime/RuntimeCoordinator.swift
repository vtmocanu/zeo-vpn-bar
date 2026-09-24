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
    private let credentialStore: CredentialStore
    private let helper: any HelperLeaseService
    private let adapters: EngineAdapterRegistry
    private let clock: any Clock<Duration>
    private let timeouts: RuntimeTimeouts
    private let observer: RuntimeStateObserver?

    public init(
        profileStore: ProfileStore,
        credentialStore: CredentialStore,
        helper: any HelperLeaseService,
        adapters: EngineAdapterRegistry = .none,
        clock: any Clock<Duration> = ContinuousClock(),
        timeouts: RuntimeTimeouts = .default,
        observer: RuntimeStateObserver? = nil
    ) {
        self.profileStore = profileStore
        self.credentialStore = credentialStore
        self.helper = helper
        self.adapters = adapters
        self.clock = clock
        self.timeouts = timeouts
        self.observer = observer
    }

    // MARK: Queries

    /// Whether the profile's backend has an installed adapter.
    public func availability(profileID: ProfileID) async throws -> EngineAvailability {
        throw RuntimeError.profileNotFound
    }

    /// The adapter-declared slots for the profile; empty when no adapter is
    /// installed.
    public func credentialSlots(profileID: ProfileID) async throws -> [CredentialSlotDescriptor] {
        []
    }

    public func state(of profileID: ProfileID) async -> ProfileRuntimeState {
        .disconnected
    }

    // MARK: Attempt lifecycle

    /// Starts a new attempt. Slots in `promptingFor` skip the saved value and
    /// prompt for a replacement (after an authentication rejection).
    @discardableResult
    public func connect(profileID: ProfileID, promptingFor: Set<CredentialSlotID> = []) async throws -> AttemptID {
        throw RuntimeError.profileNotFound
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
        throw RuntimeError.staleAttempt
    }

    /// Re-reads saved credentials after the Keychain unlocks.
    public func retryCredentialAccess(profileID: ProfileID, attemptID: AttemptID) async throws {
        throw RuntimeError.staleAttempt
    }

    /// Retries persisting candidates that hit a persistence warning.
    public func retryCredentialPersistence(profileID: ProfileID, attemptID: AttemptID) async throws {
        throw RuntimeError.staleAttempt
    }

    /// Cancels an in-progress attempt (`failed(.userCancelled)`) or disconnects a
    /// connected one. Returns once the attempt has fully ended.
    public func disconnect(profileID: ProfileID) async {}

    // MARK: Cleanup

    /// Deletes a profile: gates new work, ends the active attempt and its owned
    /// cleanup, records the cleanup entry, and drives every step.
    public func deleteProfile(id: ProfileID) async throws {
        throw RuntimeError.profileNotFound
    }

    /// Explicitly retries owed cleanup for one profile. Never loops.
    public func retryCleanup(profileID: ProfileID) async throws {
        throw RuntimeError.profileNotFound
    }

    /// Startup resume: drives every cleanup entry (pending and retryable-failed
    /// steps) and recovers every outstanding lease intent.
    public func resumeCleanup() async throws {
        throw RuntimeError.cleanupUnavailable(.profileStoreUnavailable)
    }
}
