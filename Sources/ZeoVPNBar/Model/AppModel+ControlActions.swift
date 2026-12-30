import AppControl
import VPNCore
import VPNRuntime

/// One `zeovpn connect` or `zeovpn disconnect` waiting for a final state. It
/// follows only the attempt it owns, known before any of that attempt's work
/// runs: a connect names the attempt it asks the runtime to create, and a
/// disconnect names the attempt it acts on.
@MainActor
final class ControlActionWatch {
    enum Kind { case connect, disconnect }

    let kind: Kind
    let profileID: ProfileID
    let name: String
    let queue: ControlFollowQueue
    let owned: AttemptID
    /// A `connectTracked`: the owned attempt's states and the result carry
    /// its token.
    let tracked: Bool
    /// Whether a state of the owned attempt has been seen since the last
    /// foreign one, so the next attempt-less state is the owned attempt's
    /// final one (the runtime runs one attempt at a time).
    private var sawOwned: Bool
    /// While the profile's deletion is pending, the first final state is
    /// held here instead of ending the action, and later states are ignored:
    /// if the deletion removes the profile the action ends `deleted`,
    /// otherwise this is delivered.
    private var held: (ControlActionOutcome, ProfileRuntimeState, String?)?
    var holding = false
    private(set) var done = false

    init(
        kind: Kind, profileID: ProfileID, name: String, queue: ControlFollowQueue, owned: AttemptID, tracked: Bool = false
    ) {
        self.kind = kind
        self.profileID = profileID
        self.name = name
        self.queue = queue
        self.owned = owned
        self.tracked = tracked
        // A disconnect names an attempt it has already seen in the mirror.
        sawOwned = kind == .disconnect
    }

    func observe(_ state: ProfileRuntimeState) {
        guard !done, held == nil else { return }
        if let attempt = state.attemptID {
            guard attempt == owned else {
                // Another attempt's state: an attempt-less state after it is
                // that attempt's, not ours.
                sawOwned = false
                return
            }
            sawOwned = true
            if kind == .connect {
                if case .connected = state { return finish(.reached, state) }
                if case .connectedWithPersistenceWarning = state {
                    return finish(.reached, state, message: "Connected, but a credential could not be saved; see the app.")
                }
            }
            // A disconnect never asks for input: it may still see the owned
            // attempt's prompt before its teardown starts.
            let event = AppModel.controlStateEvent(
                state, id: profileID, name: name, input: kind == .connect, attempt: tracked ? owned : nil
            )
            queue.push(frame: .stateEvent(event))
            return
        }
        guard sawOwned else { return }
        switch state {
        case .disconnected: finish(kind == .connect ? .endedDisconnected : .reached, state)
        case .failed: finish(.failed, state)
        case .cleanupPending: finish(.cleanupPending, state)
        default: break
        }
    }

    func finish(_ outcome: ControlActionOutcome, _ state: ProfileRuntimeState, message: String? = nil) {
        guard !done else { return }
        if holding, outcome != .deleted {
            if held == nil { held = (outcome, state, message) }
            return
        }
        done = true
        var cleanup: ControlCleanup?
        if case .cleanupPending(let summary) = state { cleanup = AppModel.controlCleanup(summary) }
        // Only a final state of the owned attempt carries its token.
        let ownState = tracked && state.attemptID == owned
        let event = AppModel.controlStateEvent(state, id: profileID, name: name, input: false, attempt: ownState ? owned : nil)
        queue.finish(with: .actionResult(ControlActionResult(
            outcome: outcome, state: event, message: message, cleanup: cleanup, attempt: tracked ? owned.rawValue : nil
        )))
    }

    /// The deletion left the profile in place: deliver a held final, or
    /// keep waiting.
    func releaseHold() {
        holding = false
        if let (outcome, state, message) = held {
            held = nil
            finish(outcome, state, message: message)
        }
    }
}

/// `zeovpn connect` and `zeovpn disconnect`: the same gates and calls as the
/// menu's Connect, Cancel and Disconnect, so the tool reaches no state the UI
/// cannot. Each streams the owned attempt's states and ends with a result.
extension AppModel {
    func controlAction(_ request: ControlRequest, profile: VPNProfile) -> ControlAnswer {
        let name = DisplayText.sanitize(profile.displayName)
        let current = runtimeStates[profile.id] ?? .disconnected
        // Descriptive only: it never asks for input, since it may describe
        // an attempt this action does not own.
        let beginEvent = Self.controlStateEvent(current, id: profile.id, name: name, input: false)
        let queue = ControlFollowQueue()
        // A tracked connect names the attempt it asks for before anything
        // runs; the token alone does not show that the attempt started.
        let tracked = request.operation == .connectTracked
        let requested = AttemptID()
        let begin: ControlResponse = tracked
            ? .trackedBegin(beginEvent, attempt: requested.rawValue) : .actionBegin(beginEvent)

        // Answered at once from the current state; nothing is registered.
        func immediate(_ outcome: ControlActionOutcome, message: String? = nil) -> ControlAnswer {
            var cleanup: ControlCleanup?
            if case .cleanupPending(let summary) = current { cleanup = Self.controlCleanup(summary) }
            queue.finish(with: .actionResult(ControlActionResult(
                outcome: outcome, state: beginEvent, message: message, cleanup: cleanup,
                attempt: tracked ? requested.rawValue : nil
            )))
            return ControlAnswer(frames: [begin], follow: queue)
        }

        let watch: ControlActionWatch
        switch request.operation {
        case .connect, .connectTracked:
            let attempt = requested
            let begun = beginManualConnect(profile.id, attempt)
            let control = connectControl(for: profile)
            guard control == .connect else {
                reconnect.manualAttemptRefused(profile.id, attempt)
                return immediate(.refused, message: Self.controlRefusal(control))
            }
            watch = ControlActionWatch(
                kind: .connect, profileID: profile.id, name: name, queue: queue, owned: attempt, tracked: tracked
            )
            register(watch)
            Task {
                // A deletion that already ended this action must not be
                // followed by a connect it no longer reports on.
                guard !watch.done else { return reconnect.manualAttemptRefused(profile.id, attempt) }
                switch await connect(profile.id, attemptID: attempt, begun: begun) {
                case .started?: break
                case .refused(let message)?: watch.finish(.refused, current, message: message.text)
                case .withdrawn?: watch.finish(.refused, current, message: UIText.runtime(.startWithdrawn))
                case nil: watch.finish(.refused, current, message: Self.controlRefusal(connectControl(for: profile)))
                }
                unregisterFinished(watch)
            }
        case .disconnect:
            // Also when the state shows no attempt: a retry can be waiting,
            // or on its way to the runtime.
            let cancelled = reconnect.disarm(profile.id) ? "The waiting automatic reconnect was cancelled." : nil
            notifications.sounds.note { $0.userDisconnected(profile.id) }
            switch current {
            case .disconnected: return immediate(.reached, message: cancelled)
            case .failed: return immediate(.failed, message: cancelled)
            case .cleanupPending: return immediate(.cleanupPending, message: cancelled)
            case .connecting(let attempt), .waitingForAuthentication(let attempt, _),
                 .waitingForCredentialAccess(let attempt), .finalizingCredentials(let attempt),
                 .connected(let attempt), .connectedWithPersistenceWarning(let attempt, _):
                watch = ControlActionWatch(kind: .disconnect, profileID: profile.id, name: name, queue: queue, owned: attempt)
                register(watch)
                Task {
                    guard !watch.done else { return }
                    do {
                        try await coordinator.disconnect(profileID: profile.id, expectedAttempt: attempt)
                    } catch {
                        watch.finish(.refused, current,
                                     message: "The attempt changed before the disconnect reached it. Check status and try again.")
                    }
                    unregisterFinished(watch)
                }
            case .disconnecting(let attempt):
                // Joins the teardown already under way for this attempt.
                watch = ControlActionWatch(kind: .disconnect, profileID: profile.id, name: name, queue: queue, owned: attempt)
                register(watch)
            }
        case .disconnectAttempt:
            // The mirror is only a pre-check: the runtime's serialized
            // disconnect decides whether the named attempt is still current.
            // The mirror follows the runtime's events in order, so once it
            // shows another attempt or none, the named one has ended.
            guard let token = request.attempt, let attempt = AttemptID(rawValue: token), current.attemptID == attempt else {
                return immediate(.staleAttempt, message: Self.staleAttemptMessage)
            }
            reconnect.disarm(profile.id, onlyIfArmed: attempt)
            notifications.sounds.note { $0.userDisconnected(profile.id, only: attempt) }
            watch = ControlActionWatch(kind: .disconnect, profileID: profile.id, name: name, queue: queue, owned: attempt)
            register(watch)
            if case .disconnecting = current { break }
            Task {
                guard !watch.done else { return }
                do {
                    try await coordinator.disconnect(profileID: profile.id, expectedAttempt: attempt)
                } catch RuntimeError.staleAttempt {
                    watch.finish(.staleAttempt, current, message: Self.staleAttemptMessage)
                } catch {
                    watch.finish(.refused, current, message: "The disconnect could not start. Check status and try again.")
                }
                unregisterFinished(watch)
            }
        case .status, .logs, .createProfile, .helperInstall, .helperRemove, .helperResume, .quit, .showProfile,
             .quitGuarded, .renameProfile:
            return .refusal(ControlError(.malformedRequest))
        }
        let key = ObjectIdentifier(watch)
        return ControlAnswer(frames: [begin], follow: queue, unsubscribe: { [weak self] in
            Task { @MainActor in self?.controlActions[key] = nil }
        })
    }

    private func register(_ watch: ControlActionWatch) {
        // A watch registered while its profile's deletion is pending holds
        // like one registered before, so request order does not matter.
        watch.holding = controlDeletions[watch.profileID] != nil
        controlActions[ObjectIdentifier(watch)] = watch
    }

    private func unregisterFinished(_ watch: ControlActionWatch) {
        if watch.done { controlActions[ObjectIdentifier(watch)] = nil }
    }

    /// From the ordered runtime event path, before anything else sees the
    /// state, so a waiter never misses its attempt's final state.
    func notifyControlActions(_ profileID: ProfileID, _ state: ProfileRuntimeState) {
        for (key, watch) in controlActions where watch.profileID == profileID {
            watch.observe(state)
            if watch.done { controlActions[key] = nil }
        }
    }

    // MARK: Deletion

    /// Deletion of `profileID` began: actions on it hold their final state
    /// until the outcome is known.
    func beginControlDeletion(_ profileID: ProfileID) {
        controlDeletions[profileID, default: 0] += 1
        for watch in controlActions.values where watch.profileID == profileID { watch.holding = true }
    }

    /// One deletion call returned and the lists were reloaded: a profile
    /// gone from the catalog ends its actions as deleted. Otherwise, once no
    /// other deletion of it is outstanding, they get their held final state
    /// or keep waiting.
    func endControlDeletion(_ profileID: ProfileID) {
        let outstanding = (controlDeletions[profileID] ?? 1) - 1
        controlDeletions[profileID] = outstanding > 0 ? outstanding : nil
        let removed = !profiles.contains { $0.id == profileID }
        for (key, watch) in controlActions where watch.profileID == profileID {
            if removed {
                watch.finish(.deleted, runtimeStates[profileID] ?? .disconnected, message: "The profile was deleted in the app.")
            } else if outstanding == 0 {
                watch.releaseHold()
            }
            if watch.done { controlActions[key] = nil }
        }
    }

    /// A backstop for a profile that leaves the catalog any other way.
    func endControlActionsForRemovedProfiles() {
        let catalog = Set(profiles.map(\.id))
        for (key, watch) in controlActions where !catalog.contains(watch.profileID)
            && controlDeletions[watch.profileID] == nil {
            watch.finish(.deleted, runtimeStates[watch.profileID] ?? .disconnected, message: "The profile was deleted in the app.")
            controlActions[key] = nil
        }
    }

    /// Ends every waiting action without a result, for quit; the tool then
    /// reports that the app stopped first.
    func finishControlActions() {
        for watch in controlActions.values { watch.queue.finish() }
        controlActions = [:]
    }

    // MARK: Mapping

    static let staleAttemptMessage = "That attempt is no longer the profile's current one; nothing was changed."

    /// `input` false omits the input request: only progress of an accepted
    /// connect's own attempt may ask the user for input. `attempt` is set
    /// only on a tracked connect's own attempt's states.
    static func controlStateEvent(
        _ state: ProfileRuntimeState, id: ProfileID, name: String, input: Bool, attempt: AttemptID? = nil
    ) -> ControlStateEvent {
        var cause: String?
        if case .failed(let failure) = state { cause = controlToken(failure) }
        var request: String?
        if input {
            switch state {
            case .waitingForAuthentication(_, .credentials): request = "credentials"
            case .waitingForAuthentication(_, .engineChallenge(let form)): request = "challenge-\(form.promptID.rawValue)"
            case .waitingForCredentialAccess: request = "keychain"
            default: request = nil
            }
        }
        return ControlStateEvent(
            id: id.rawValue, name: name, state: controlToken(state), stateText: RuntimeText.state(state),
            failureCause: cause, inputRequest: request, attempt: attempt?.rawValue
        )
    }

    /// Why Connect is not offered, in the menu's own wording.
    static func controlRefusal(_ control: ConnectControl) -> String {
        switch control {
        case .notInstalled(let backend): return UIText.backend(backend)
        case .unavailable(let reason): return reason.text
        case .disconnect, .cancel: return "The profile already has an attempt; disconnect it first."
        case .connect: return "Connect is available; try again."
        }
    }
}
