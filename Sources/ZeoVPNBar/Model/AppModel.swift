import CredentialStore
import Foundation
import Observation
import ProfileStore
import VPNCore
import VPNRuntime

/// One runtime state change, as the runtime observer reported it.
struct RuntimeEvent: Sendable {
    let profileID: ProfileID
    let state: ProfileRuntimeState
}

/// The app's single main-actor model. It owns the runtime coordinator built
/// from ``AppDependencies`` and mirrors runtime, store, credential, and helper
/// state for the views. Views never call a store or the runtime directly.
@MainActor @Observable
final class AppModel {
    @ObservationIgnored let dependencies: AppDependencies
    @ObservationIgnored let coordinator: RuntimeCoordinator
    @ObservationIgnored private var drain: Task<Void, Never>?

    /// The latest state per profile, in runtime order.
    private(set) var runtimeStates: [ProfileID: ProfileRuntimeState] = [:]
    /// Secrets submitted without Remember for the current attempt.
    private(set) var memoryOnly: Set<MemoryOnlyCredential> = []
    /// The latest action error per profile.
    var profileMessages: [ProfileID: UIMessage] = [:]
    /// A startup failure that is not tied to one profile.
    var startupMessage: UIMessage?

    init(dependencies: AppDependencies) {
        self.dependencies = dependencies
        let (events, continuation) = AsyncStream.makeStream(of: RuntimeEvent.self, bufferingPolicy: .unbounded)
        coordinator = RuntimeCoordinator(
            profileStore: dependencies.profileStore,
            credentialStore: dependencies.credentialStore,
            helper: dependencies.helperLeaseService,
            adapters: dependencies.adapters,
            clock: dependencies.clock,
            timeouts: dependencies.timeouts,
            // Runs inside a profile runtime: it only enqueues.
            observer: { profileID, state in
                continuation.yield(RuntimeEvent(profileID: profileID, state: state))
            }
        )
        drain = Task { [weak self] in
            for await event in events {
                guard let self else { return }
                await self.receive(event)
            }
        }
    }

    var credentialStore: CredentialStore { dependencies.credentialStore }
    var profileStore: ProfileStore { dependencies.profileStore }

    // MARK: Runtime events

    private func receive(_ event: RuntimeEvent) async {
        apply(event)
    }

    private func apply(_ event: RuntimeEvent) {
        runtimeStates[event.profileID] = event.state
        let current = event.state.attemptID
        memoryOnly = memoryOnly.filter { $0.profileID != event.profileID || $0.attemptID == current }
    }

    // MARK: Credentials

    /// Submits a prompted secret for the profile's current attempt. The secret
    /// is moved into the returned task; an absent prompt drops it unread.
    @discardableResult
    func submitCredential(
        profileID: ProfileID,
        slotID: CredentialSlotID,
        secret: consuming SecretBytes,
        remember: Bool
    ) -> Task<Void, Never>? {
        guard case .waitingForAuthentication(let attemptID, .credentials(let slots))? = runtimeStates[profileID],
              slots.contains(slotID)
        else {
            return nil
        }
        let handoff = SecretHandoff(secret)
        return Task {
            await self.submit(handoff, profileID: profileID, attemptID: attemptID, slotID: slotID, remember: remember)
        }
    }

    private func submit(
        _ handoff: SecretHandoff,
        profileID: ProfileID,
        attemptID: AttemptID,
        slotID: CredentialSlotID,
        remember: Bool
    ) async {
        guard let secret = handoff.take() else { return }
        do {
            try await coordinator.submitCredential(
                profileID: profileID,
                attemptID: attemptID,
                slotID: slotID,
                secret: secret,
                remember: remember
            )
            if !remember, runtimeStates[profileID]?.attemptID == attemptID {
                memoryOnly.insert(MemoryOnlyCredential(profileID: profileID, attemptID: attemptID, slotID: slotID))
            }
        } catch let error as RuntimeError {
            profileMessages[profileID] = .runtime(error)
        } catch {
            profileMessages[profileID] = .unexpected
        }
    }
}

/// A secret that was used for one attempt without being remembered.
struct MemoryOnlyCredential: Hashable, Sendable {
    let profileID: ProfileID
    let attemptID: AttemptID
    let slotID: CredentialSlotID
}

extension AppModel {
    /// Loads the stores and resumes owed cleanup. Called once after launch.
    func start() async {
        do {
            try await profileStore.load()
        } catch let error as ProfileStoreError {
            startupMessage = .profileStore(error)
        } catch {
            startupMessage = .unexpected
        }
    }

    /// Starts an attempt. Slots in `promptingFor` ask for a replacement.
    func connect(_ profileID: ProfileID, promptingFor: Set<CredentialSlotID> = []) async {
        do {
            try await coordinator.connect(profileID: profileID, promptingFor: promptingFor)
        } catch let error as RuntimeError {
            profileMessages[profileID] = .runtime(error)
        } catch {
            profileMessages[profileID] = .unexpected
        }
    }
}
