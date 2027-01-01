import AppControl
import VPNCore

/// `zeovpn helper install`, `zeovpn helper remove` and `zeovpn helper
/// resume` (PRD #17, issue #31): the Helper page's own actions with its
/// own checks, so the tool reaches no helper state the window cannot. Each answer opens with the helper's status, sent
/// before anything is awaited, then streams until its result.
extension AppModel {
    func controlHelperRemove() -> ControlAnswer {
        let begin = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
        let queue = ControlFollowQueue()
        let key = ObjectIdentifier(queue)
        controlHelperQueues[key] = queue
        Task {
            // The begin frame is what the app last saw; decide on a read
            // started now, as the helper may have changed since.
            await readFreshHelperStatus()
            // The client left, or the app is quitting, before anything began.
            guard controlHelperQueues[key] != nil else { return }
            let state = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
            @MainActor func refuse(_ message: String) {
                queue.finish(with: .helperResult(ControlHelperResult(outcome: .refused, helper: state, message: message)))
                controlHelperQueues[key] = nil
            }
            // The window offers Remove Helper while ready or paused, and
            // Retry after an incomplete removal; Remove Anyway stays in the
            // window.
            let actions = helperStatus.actions
            guard actions.contains(.removeHelper) || actions.contains(.retryRemoval) else {
                return refuse("Remove Helper is not available now. " + helperStatus.summary)
            }
            // The window's own check before its confirmation; the runtime's
            // removal gate checks again once the removal starts.
            let blocking = profilesBlockingHelperRemoval()
            guard blocking.isEmpty else {
                return refuse(UIMessage.helperRemovalBlocked(profiles: blocking).text)
            }
            let result = await removeHelper(ledgerPolicy: .requireEmpty)
            let after = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
            queue.finish(with: .helperResult(Self.controlHelperResult(result, state: after)))
            controlHelperQueues[key] = nil
        }
        return ControlAnswer(frames: [.helperBegin(begin)], follow: queue, unsubscribe: { [weak self] in
            // A removal that has started runs to its end in the app.
            Task { @MainActor in self?.controlHelperQueues[key] = nil }
        })
    }

    /// Resume Helper with the window's checks. A helper that is already
    /// ready needs no resume and answers `resumed`, as the helper itself
    /// answers already active.
    func controlHelperResume() -> ControlAnswer {
        let begin = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
        let queue = ControlFollowQueue()
        let key = ObjectIdentifier(queue)
        controlHelperQueues[key] = queue
        Task {
            await readFreshHelperStatus()
            guard controlHelperQueues[key] != nil else { return }
            @MainActor func finish(_ outcome: ControlHelperOutcome, _ message: String?) {
                let state = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
                queue.finish(with: .helperResult(ControlHelperResult(outcome: outcome, helper: state, message: message)))
                controlHelperQueues[key] = nil
            }
            switch helperStatus {
            case .ready, .outdated: return finish(.resumed, "The helper is not paused.")
            default: break
            }
            guard helperStatus.actions.contains(.resumeHelper) else {
                return finish(.refused, "Resume Helper is not available now. " + helperStatus.summary)
            }
            switch await resumeHelper() {
            case .resumed: finish(.resumed, nil)
            case .busy(let message): finish(.refused, message)
            case .failed(let message): finish(.failed, message)
            }
        }
        return ControlAnswer(frames: [.helperBegin(begin)], follow: queue, unsubscribe: { [weak self] in
            // A resume that has started runs to its end in the app.
            Task { @MainActor in self?.controlHelperQueues[key] = nil }
        })
    }

    func controlHelperInstall() -> ControlAnswer {
        let begin = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
        let queue = ControlFollowQueue()
        // Counted before any read starts, so a removal that runs during the
        // first fresh read counts as one during the wait.
        let waiter = HelperInstallWaiter(queue: queue, removalsAtArrival: helperRemovalsStarted)
        let key = ObjectIdentifier(waiter)
        controlHelperWaiters[key] = waiter
        // The app's own bound, whatever the client asked for and whether or
        // not a registration or a status read is stuck.
        let lifetime = helperWaiterLifetime
        waiter.expiry = Task { [weak self, weak waiter] in
            try? await Task.sleep(for: lifetime)
            guard !Task.isCancelled, let waiter else { return }
            waiter.expire()
            self?.controlHelperWaiters[key] = nil
        }
        Task {
            // The begin frame is what the app last saw; decide on a read
            // started now.
            await readFreshHelperStatus()
            guard !waiter.done, controlHelperWaiters[key] != nil else { return }
            // Only a command that found the registration already enabled
            // treats notResponding as final; one that registers, or waits on
            // an approval, is waiting on a fresh start, which can be slow.
            waiter.refusesNotResponding = helperPublishedRegistration == .enabled
            switch helperStatus {
            case .ready:
                break
            case .notInstalled:
                // The window's own Install, joined with any registration in
                // flight; it returns after that registration's fresh read.
                let result = await installHelper()
                if result == .failed {
                    switch helperStatus {
                    case .approvalRequired, .ready: break
                    default:
                        waiter.finish(.failed, Self.controlHelperState(helperStatus, names: nil),
                                      message: UIMessage.helperRegistrationFailed.text)
                    }
                }
            case .approvalRequired, .unreachableOrUntrusted:
                // Registered already: waiting for a person, or for macOS to
                // start the helper. Nothing to register.
                break
            case .notResponding:
                // Registered, and not starting: no registration can reach a
                // helper that is running and does not answer.
                waiter.finish(.refused, Self.controlHelperState(helperStatus, names: nil),
                              message: HelperInstallWaiter.notRespondingMessage)
            case .paused:
                // Classified by the waiter, as every later reading is: a
                // removal may have started while this first read ran.
                break
            case .unavailable where helperPublishedRegistration == .enabled:
                // Registered, and its probe failed: an approved or rebuilt
                // app's helper starting. Nothing to register.
                break
            default:
                // Includes `unavailable` with an unknown registration: the
                // window offers only Check Again there, and nothing says
                // whether registering would help.
                waiter.finish(.refused, Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames()),
                              message: "Install Helper is not available now. " + helperStatus.summary)
            }
            // From here a fresh not installed means the registration was
            // refused or undone, and the first fresh state is always sent.
            waiter.decided()
            evaluateHelperWaiters()
            if waiter.done { controlHelperWaiters[key] = nil } else { ensureHelperWaitLoop() }
        }
        return ControlAnswer(frames: [.helperBegin(begin)], follow: queue, unsubscribe: { [weak self, weak waiter] in
            // The client stopped waiting (Ctrl-C, its timeout, or it ended):
            // a registration already submitted stays submitted.
            Task { @MainActor in
                waiter?.close()
                self?.controlHelperWaiters[key] = nil
            }
        })
    }

    /// Checks every decided install waiter against the current helper
    /// status: called after each published status read and when removal
    /// starts.
    func evaluateHelperWaiters() {
        guard !controlHelperWaiters.isEmpty else { return }
        let state = Self.controlHelperState(helperStatus, names: helperRemovalIncompleteNames())
        for (key, waiter) in controlHelperWaiters {
            waiter.observe(helperStatus, state: state, removalsStarted: helperRemovalsStarted)
            if waiter.done { controlHelperWaiters[key] = nil }
        }
    }

    /// Starts the re-read loop unless it runs. It reads only while a waiter
    /// exists, so when nobody waits the app reads the helper on no timer
    /// beyond the one delayed read per unresponsive episode (issue #29).
    private func ensureHelperWaitLoop() {
        guard helperWaitLoop == nil else { return }
        helperWaitLoop = Task { [weak self] in
            while true {
                guard let interval = self?.helperWaitInterval else { return }
                try? await Task.sleep(for: interval)
                guard let self else { return }
                if controlHelperWaiters.isEmpty { break }
                await refreshHelperStatus()
                evaluateHelperWaiters()
                if controlHelperWaiters.isEmpty { break }
            }
            self?.helperWaitLoop = nil
        }
    }

    /// Ends every waiting helper command without a result, for quit; the
    /// tool then reports that the app stopped first.
    func finishControlHelpers() {
        for queue in controlHelperQueues.values { queue.finish() }
        controlHelperQueues = [:]
        for waiter in controlHelperWaiters.values { waiter.close() }
        controlHelperWaiters = [:]
        helperUnresponsiveCheck?.cancel()
        helperUnresponsiveCheck = nil
        // Kept, so that stop() can wait for its end.
        helperCleanupCheck?.cancel()
    }

    static func controlHelperResult(_ result: HelperRemovalResult, state: ControlHelperState) -> ControlHelperResult {
        switch result {
        case .removed:
            return ControlHelperResult(outcome: .removed, helper: state)
        case .refused(let message):
            return ControlHelperResult(outcome: .refused, helper: state, message: message)
        case .incomplete(let profiles, let text):
            // This removal's own records, not whatever the status shows now:
            // a later read the helper fails can hide the incomplete state.
            let own = ControlHelperState(state: "removalIncomplete", text: text, profiles: profiles)
            return ControlHelperResult(outcome: .incomplete, helper: own, message: text)
        case .failed(let message):
            return ControlHelperResult(outcome: .failed, helper: state, message: message)
        }
    }

    /// `names` is the removal's outstanding profiles for
    /// `removalIncomplete`, nil when its records could not be read.
    static func controlHelperState(_ status: HelperStatus, names: [String]?) -> ControlHelperState {
        var profiles: [String]?
        if case .removalIncomplete = status { profiles = names }
        return ControlHelperState(state: controlToken(status), text: status.summary, profiles: profiles)
    }

    static func controlToken(_ status: HelperStatus) -> String {
        switch status {
        case .notIncludedInThisBuild: return "notIncludedInThisBuild"
        case .notInstalled: return "notInstalled"
        case .approvalRequired: return "approvalRequired"
        case .unreachableOrUntrusted: return "unreachableOrUntrusted"
        case .notResponding: return "notResponding"
        case .incompatible, .outdated: return "incompatible"
        case .unavailable: return "unavailable"
        case .paused: return "paused"
        case .ready: return "ready"
        case .removing: return "removing"
        case .removalIncomplete: return "removalIncomplete"
        case .removalNeedsAttention: return "removalNeedsAttention"
        }
    }
}

/// One `zeovpn helper install` waiting for the helper to become ready.
@MainActor
final class HelperInstallWaiter {
    let queue: ControlFollowQueue
    /// The last fresh state, for a timeout's answer; nil until the app has
    /// read the helper for this waiter, as the begin frame's state may be
    /// stale and must not ask a person for an approval.
    private(set) var last: ControlHelperState?
    /// The last state sent after the begin frame; nil until the first fresh
    /// state, which is always sent so a client can act on it.
    private var sent: ControlHelperState?
    /// Its fresh read and any registration are done: until then the status
    /// may describe the helper before them.
    private var isDecided = false
    private(set) var done = false
    var expiry: Task<Void, Never>?

    /// Whether `notResponding` ends this waiter, refused: set at its fresh
    /// read, true only when the registration was already enabled then. A
    /// command that registered or waited on an approval keeps waiting
    /// through `notResponding` until a terminal state or its own deadline.
    var refusesNotResponding = false

    /// Removals the app had started when this command arrived.
    let removalsAtArrival: UInt64

    /// Why install ends at `paused` from an earlier removal.
    static let pausedMessage = "The helper is installed but paused, as an earlier removal left it. "
        + "Resume it with zeovpn helper resume, or Resume Helper in the app."

    /// Why install ends at `notResponding` instead of waiting for it.
    static let notRespondingMessage = "The helper is registered but not responding, so installing it cannot help. "
        + HelperStatus.notResponding.summary

    init(queue: ControlFollowQueue, removalsAtArrival: UInt64 = 0) {
        self.queue = queue
        self.removalsAtArrival = removalsAtArrival
    }

    func decided() { isDecided = true }

    /// `removalsStarted` is the app's count of removals started. The one
    /// classification of `paused`, for the first fresh reading and every
    /// later one: with no removal started since this command arrived it is
    /// the helper's own paused mode, restored from an earlier removal when it
    /// was registered again (refused); after one, a removal during the wait
    /// paused it (failed), even if no reading saw `removing`.
    func observe(_ status: HelperStatus, state: ControlHelperState, removalsStarted: UInt64) {
        guard !done, isDecided else { return }
        last = state
        if state != sent {
            sent = state
            // A result carries its own state; an event before it would only
            // repeat it.
            if !isTerminal(status) { queue.push(frame: .helperEvent(state)) }
        }
        switch status {
        case .ready:
            finish(.ready, state)
        case .incompatible, .outdated, .notIncludedInThisBuild:
            finish(.failed, state, message: status.summary)
        case .notInstalled:
            finish(.failed, state, message: "The helper was not approved, or was removed, while waiting.")
        case .paused where removalsStarted == removalsAtArrival:
            finish(.refused, state, message: Self.pausedMessage)
        case .removing, .removalIncomplete, .removalNeedsAttention, .paused:
            finish(.failed, state, message: "The helper was removed or paused while waiting.")
        case .notResponding:
            if refusesNotResponding { finish(.refused, state, message: Self.notRespondingMessage) }
        case .approvalRequired, .unreachableOrUntrusted, .unavailable:
            // Waiting for a person, or for macOS to start the helper.
            break
        }
    }

    private func isTerminal(_ status: HelperStatus) -> Bool {
        switch status {
        case .notResponding: return refusesNotResponding
        case .approvalRequired, .unreachableOrUntrusted, .unavailable: return false
        default: return true
        }
    }

    func expire() {
        finish(.timedOut, last, message: "The app stopped waiting.")
    }

    func finish(_ outcome: ControlHelperOutcome, _ state: ControlHelperState?, message: String? = nil) {
        guard !done else { return }
        done = true
        last = state
        expiry?.cancel()
        queue.finish(with: .helperResult(ControlHelperResult(outcome: outcome, helper: state, message: message)))
    }

    /// Ends the stream without a result: the client left, or the app quits.
    func close() {
        guard !done else { return }
        done = true
        expiry?.cancel()
        queue.finish()
    }
}
