import HelperClient
import VPNCore
import VPNRuntime

extension AppModel {
    /// Reads the helper status. Called on start, on app activation, after a
    /// registration request, from Check again, and when a connection attempt
    /// settles (connected, failed, disconnected or cleanup pending); on a
    /// timer only while an install waits, and once per unresponsive episode
    /// to confirm `notResponding` (issue #29). A removal phase is laid over
    /// what the helper reports.
    ///
    /// Reads are serialized. A call joins a read already running under the
    /// same phase generation; a call after a phase change waits for that read,
    /// whose result is then discarded, and starts its own. So no read started
    /// before a phase change is published after it, and a caller that needs
    /// the state after its own change always gets a read started after it.
    /// With `startingNewRead`, a call never joins: it queues a read behind the
    /// running one, for a caller whose change (a settled attempt taking or
    /// releasing a lease) does not advance the phase generation. Each read
    /// starts only after the previous one is published or discarded, so an
    /// older lease count is never published over a newer one.
    func refreshHelperStatus(startingNewRead: Bool = false) async {
        guard !isStopped else { return }
        let generation = helperPhaseGeneration
        if !startingNewRead, let running = helperRefresh, running.generation == generation {
            helperReadJoins += 1
            await running.task.value
            return
        }
        let previous = helperRefresh?.task
        let task = Task { @MainActor [weak self] in
            await previous?.value
            await self?.readHelperStatus(generation: generation)
        }
        helperRefresh = (generation, task)
        await task.value
        if helperRefresh?.task == task { helperRefresh = nil }
    }

    /// Reads the helper status until a read of the current phase is
    /// published, for a caller that decides on it: a read discarded by a
    /// phase change leaves `helperStatus` describing the helper before it.
    func readFreshHelperStatus() async {
        while !isStopped {
            let generation = helperPhaseGeneration
            await refreshHelperStatus()
            if helperPublishedGeneration == generation, helperPhaseGeneration == generation { return }
        }
    }

    private func readHelperStatus(generation: UInt64) async {
        let observation = await dependencies.helperStatusSource.observe()
        // The phase changed while this read was out: it describes a helper
        // that may no longer exist in that form.
        guard helperPhaseGeneration == generation else { return }
        let resolved = HelperStatus.resolve(registration: observation.registration, probe: observation.probe)
        let (status, episode) = HelperUnresponsiveness.apply(
            resolved,
            registration: observation.registration,
            removing: helperRemovalPhase != nil,
            episode: helperUnresponsive,
            generation: generation,
            now: helperNow(),
            threshold: helperUnresponsiveThreshold,
            spacing: helperUnresponsiveSpacing
        )
        setUnresponsiveEpisode(episode)
        // Manual recovery ends when the helper is active or explicitly not
        // registered. A transient notFound or unreachable read preserves the
        // phase for the next paused read.
        if helperRemovalPhase == .needsAttention(.manualRecovery),
           Self.endsManualRecovery(resolved, registration: observation.registration) {
            setHelperRemovalPhase(nil)
        }
        // Not during the removal: the helper still reads ready until it pauses.
        if helperRemovalUnresolved, helperRemovalPhase == nil {
            switch resolved {
            case .ready, .outdated, .notInstalled: helperRemovalUnresolved = false
            default: break
            }
        }
        helperStatus = HelperStatus.overlay(status, phase: helperRemovalPhase)
        helperPublishedGeneration = generation
        helperPublishedRegistration = observation.registration
        // A recorded approval or healthy service supersedes a register error,
        // including when observed later on activation or a manual refresh.
        if helperMessage == .helperRegistrationFailed {
            switch resolved {
            case .approvalRequired, .ready:
                helperMessage = nil
            default:
                break
            }
        }
        evaluateHelperWaiters()
        rereadWhileCleanupHolds()
    }

    func performHelperAction(_ action: HelperAction) async {
        guard !isStopped, offeredHelperActions.contains(action) || helperStatus.actions.contains(action) else { return }
        switch action {
        case .installHelper:
            _ = await installHelper()
        case .openSystemSettings:
            dependencies.helperStatusSource.openSystemSettings()
        case .checkAgain:
            helperMessage = nil
            await refreshHelperStatus()
        case .removeHelper, .retryRemoval:
            _ = await removeHelper(ledgerPolicy: .requireEmpty)
        case .removeAnyway:
            _ = await removeHelper(ledgerPolicy: .proceedWithOutstanding)
        case .resumeHelper:
            _ = await resumeHelper()
        }
    }

    /// Registers the helper, joining a registration already in flight so
    /// the window and any command register once, then reads its status
    /// afresh. The result is resolved by that read: a recorded approval or
    /// a healthy helper clears a registration error.
    @discardableResult
    func installHelper() async -> HelperRegistrationResult {
        guard !isStopped else { return .failed }
        if let running = helperRegistration { return await running.value }
        // A read that started before the submit describes the helper before
        // it, and one that overlaps it may too. The shared task owns the
        // whole registration, through its fresh read, so a caller arriving
        // at any point before that read is published joins it instead of
        // registering again.
        advanceHelperPhase()
        let source = dependencies.helperStatusSource
        let registration = Task { @MainActor [weak self] in
            let result = await source.register()
            guard let self else { return result }
            advanceHelperPhase()
            helperMessage = result == .failed ? .helperRegistrationFailed : nil
            await readFreshHelperStatus()
            helperRegistration = nil
            return result
        }
        helperRegistration = registration
        return await registration.value
    }

    /// The text the profile's lease cleanup section renders, or nil when it
    /// shows nothing. With no registration, the section describes outstanding
    /// app records awaiting reinstall. Status observation does not erase those
    /// records or establish that helper-side cleanup completed.
    func leaseCleanupLines(_ id: ProfileID, state: ProfileRuntimeState) -> LeaseCleanupLines? {
        if let summary = leaseReleaseCleanup(id) {
            if helperStatus == .notInstalled {
                return LeaseCleanupLines(headline: leaseRecordsNotice, details: [])
            }
            return LeaseCleanupLines(
                headline: nil,
                details: ["The helper lease of the last connection was not released."] + summary.failures.map(UIText.cleanupFailure)
            )
        }
        if profilesWithLeaseRecords.contains(id), state.attemptID == nil {
            return LeaseCleanupLines(headline: leaseRecordsNotice, details: [])
        }
        return nil
    }

    /// The per-profile note for outstanding lease records. With no helper
    /// installed, it says they clear when the helper is reinstalled.
    var leaseRecordsNotice: String {
        if helperStatus == .notInstalled {
            return "Helper lease records for this profile are outstanding. They clear when the helper is reinstalled."
        }
        return "Helper lease records for this profile are outstanding."
    }

    private static func endsManualRecovery(_ resolved: HelperStatus, registration: HelperRegistrationObservation?) -> Bool {
        switch resolved {
        case .ready, .outdated: return true
        default: return registration == .notRegistered
        }
    }

    /// Records the episode a published read left. A new episode replaces
    /// the old one's delayed read with its own; an ended one cancels it; the
    /// same episode with more counted reads keeps its delayed read. That
    /// read, at the threshold, is the idle path's second counted read.
    private func setUnresponsiveEpisode(_ episode: HelperUnresponsiveEpisode?) {
        if let episode, let current = helperUnresponsive, episode.isSameEpisode(as: current) {
            helperUnresponsive = episode
            return
        }
        guard !isStopped, episode != helperUnresponsive else { return }
        helperUnresponsiveCheck?.cancel()
        helperUnresponsiveCheck = nil
        helperUnresponsive = episode
        guard let episode else { return }
        let delay = (episode.since + helperUnresponsiveThreshold) - helperNow() + helperUnresponsiveMargin
        let sleep = helperSleep
        helperUnresponsiveCheck = Task { [weak self] in
            try? await sleep(delay)
            guard !Task.isCancelled else { return }
            await self?.checkUnresponsiveHelper(episode)
        }
    }

    /// The delayed read for `episode`: a fresh read, unless that episode has
    /// ended or been replaced since, its generation is no longer current
    /// (a phase change not yet followed by a published read), or the status
    /// no longer shows it.
    func checkUnresponsiveHelper(_ episode: HelperUnresponsiveEpisode) async {
        guard helperUnresponsive?.isSameEpisode(as: episode) == true, episode.generation == helperPhaseGeneration,
              helperStatus == .unreachableOrUntrusted else { return }
        await refreshHelperStatus()
    }

    // MARK: Removal

    /// Names of the profiles whose mirrored state shows an attempt under way
    /// (connecting through disconnecting). The view refuses Remove before
    /// confirming while any exist; the removal itself asks the runtime.
    func profilesBlockingHelperRemoval() -> [String] {
        profiles
            .filter { (runtimeStates[$0.id] ?? .disconnected).attemptID != nil }
            .map { DisplayText.sanitize($0.displayName) }
    }

    /// Names of the profiles a removal left lease records for, or nil when
    /// the records could not be read.
    func helperRemovalIncompleteNames() -> [String]? {
        guard case .removalIncomplete(let ids) = helperStatus else { return [] }
        return ids.map { $0.map { id in namesSeen[id].map(DisplayText.sanitize) ?? "A deleted profile" } }
    }

    /// Runs one removal and returns its own result, so a caller reporting it
    /// never reads shared UI state that another action may have changed.
    func removeHelper(ledgerPolicy: HelperRemovalLedgerPolicy) async -> HelperRemovalResult {
        await unlessStopped { await removeHelperNow(ledgerPolicy: ledgerPolicy) } ?? .refused(UIMessage.helperRemovalBusy.text)
    }

    private func removeHelperNow(ledgerPolicy: HelperRemovalLedgerPolicy) async -> HelperRemovalResult {
        guard helperRemovalPhase != .removing else {
            helperMessage = .helperRemovalBusy
            return .refused(UIMessage.helperRemovalBusy.text)
        }
        reconnect.endAllSequences()
        let previous = helperRemovalPhase
        setHelperRemovalPhase(.removing)
        helperMessage = nil
        helperStatus = .removing
        evaluateHelperWaiters()

        // The runtime closes its removal gate before it reports the profiles
        // with an attempt, so no connect that already passed the UI's check
        // can gain an attempt unseen. The gate stays closed until this removal
        // ends; it is reopened before the phase changes, so a later removal
        // cannot begin while this one still holds the gate, and the token
        // keeps this removal from reopening a gate a later one closed.
        guard let (token, active) = await coordinator.beginHelperRemoval() else {
            // Another removal holds the runtime's gate.
            setHelperRemovalPhase(previous)
            helperMessage = .helperRemovalBusy
            await refreshHelperStatus()
            return .refused(UIMessage.helperRemovalBusy.text)
        }
        guard active.isEmpty else {
            await coordinator.endHelperRemoval(token)
            setHelperRemovalPhase(previous)
            let blocked = UIMessage.helperRemovalBlocked(profiles: names(of: active))
            helperMessage = blocked
            await refreshHelperStatus()
            return .refused(blocked.text)
        }

        let hooks = HelperRemovalHooks(
            drainLedger: { [weak self] in await self?.drainLeaseLedger() ?? .outstanding },
            afterServiceCall: { [weak self] in await self?.refreshHelperStatus() }
        )
        let outcome = await dependencies.helperRemoval.remove(ledgerPolicy: ledgerPolicy, hooks: hooks)
        await coordinator.endHelperRemoval(token)
        return await finishRemoval(outcome, previous: previous)
    }

    /// Sanitized names in catalog order; a profile no longer in the catalog
    /// keeps the name seen this session.
    private func names(of ids: [ProfileID]) -> [String] {
        let listed = profiles.filter { ids.contains($0.id) }.map(\.id)
        let rest = ids.filter { !listed.contains($0) }
        return (listed + rest).map { id in namesSeen[id].map(DisplayText.sanitize) ?? "A deleted profile" }
    }

    /// Runs owed cleanup, then reports whether any lease intent is left. An
    /// unreadable ledger counts as outstanding.
    private func drainLeaseLedger() async -> HelperRemovalLedger {
        await resumeCleanupIfReady()
        await reloadCleanupLists()
        do {
            return try await profileStore.leaseIntents().isEmpty ? .empty : .outstanding
        } catch {
            return .outstanding
        }
    }

    private func finishRemoval(_ outcome: HelperRemovalOutcome, previous: HelperRemovalPhase?) async -> HelperRemovalResult {
        let result: HelperRemovalResult
        switch outcome {
        case .removed:
            setHelperRemovalPhase(nil)
            result = .removed
        case .busy:
            setHelperRemovalPhase(previous)
            helperMessage = .helperRemovalBusy
            result = .refused(UIMessage.helperRemovalBusy.text)
        case .needsAttention(let attention):
            let problem = HelperRemovalProblem(attention)
            setHelperRemovalPhase(.needsAttention(problem))
            result = .failed(HelperStatus.removalNeedsAttention(problem).summary)
        case .ledgerOutstanding:
            if let intents = try? await profileStore.leaseIntents() {
                var ids: [ProfileID] = []
                for intent in intents where !ids.contains(intent.profileID) {
                    ids.append(intent.profileID)
                }
                setHelperRemovalPhase(.incomplete(ids))
                result = .incomplete(
                    profiles: ids.map { id in namesSeen[id].map(DisplayText.sanitize) ?? "A deleted profile" },
                    text: HelperStatus.removalIncomplete(profiles: ids).summary
                )
            } else {
                setHelperRemovalPhase(.incomplete(nil))
                result = .incomplete(profiles: nil, text: HelperStatus.removalIncomplete(profiles: nil).summary)
            }
        case .cleanupIncomplete(let failed, let remaining):
            setHelperRemovalPhase(nil)
            helperMessage = .helperRemovalCleanupFailed(failedLeases: failed, attemptsRemaining: remaining)
            result = .failed(UIMessage.helperRemovalCleanupFailed(failedLeases: failed, attemptsRemaining: remaining).text)
        case .inUseElsewhere:
            setHelperRemovalPhase(nil)
            helperMessage = .helperInUseElsewhere
            result = .failed(UIMessage.helperInUseElsewhere.text)
        case .helperRefused(let code, let remaining):
            setHelperRemovalPhase(nil)
            helperMessage = .helperRemovalRefused(code, attemptsRemaining: remaining)
            result = .failed(UIMessage.helperRemovalRefused(code, attemptsRemaining: remaining).text)
        case .helperUnreachable(let failure):
            setHelperRemovalPhase(nil)
            helperMessage = .helperUnreachable(failure)
            result = .failed(UIMessage.helperUnreachable(failure).text)
        case .gateRefused:
            setHelperRemovalPhase(nil)
            helperMessage = .helperRemovalNotConfirmed
            result = .failed(UIMessage.helperRemovalNotConfirmed.text)
        case .serviceUnregisterFailed:
            setHelperRemovalPhase(nil)
            helperMessage = .helperRemovalServiceFailed
            result = .failed(UIMessage.helperRemovalServiceFailed.text)
        }
        await refreshHelperStatus()
        await reloadCleanupLists()
        return result
    }

    /// Resume Helper, for the window and `zeovpn helper resume`: asks the
    /// helper to leave its paused mode, sets the window's message as before,
    /// and reads the status afresh. The result is in the window's words.
    @discardableResult
    func resumeHelper() async -> HelperResumeResult {
        await unlessStopped { await resumeHelperNow() } ?? .busy(UIMessage.helperRemovalBusy.text)
    }

    private func resumeHelperNow() async -> HelperResumeResult {
        guard helperRemovalPhase != .removing else {
            helperMessage = .helperRemovalBusy
            return .busy(UIMessage.helperRemovalBusy.text)
        }
        let result: HelperResumeResult
        switch await dependencies.helperRemoval.resume() {
        case .resumed:
            setHelperRemovalPhase(nil)
            helperMessage = nil
            result = .resumed
        case .busy:
            helperMessage = .helperRemovalBusy
            result = .busy(UIMessage.helperRemovalBusy.text)
        case .needsManualRecovery:
            setHelperRemovalPhase(.needsAttention(.manualRecovery))
            helperMessage = nil
            result = .failed(HelperStatus.removalNeedsAttention(.manualRecovery).summary)
        case .removalOwnedElsewhere:
            helperMessage = .helperRemovalOwnedElsewhere
            result = .failed(UIMessage.helperRemovalOwnedElsewhere.text)
        case .helperRefused(let code):
            helperMessage = .helperResumeRefused(code)
            result = .failed(UIMessage.helperResumeRefused(code).text)
        case .helperUnreachable(let failure):
            helperMessage = .helperUnreachable(failure)
            result = .failed(UIMessage.helperUnreachable(failure).text)
        }
        await refreshHelperStatus()
        return result
    }
}

extension HelperRemovalProblem {
    init(_ attention: HelperRemovalAttention) {
        switch attention {
        case .retryLimitReached: self = .retryLimitReached
        case .permanentCleanupFailure: self = .permanentCleanupFailure
        }
    }
}

/// How one Resume Helper ended. Messages are the window's own wording.
enum HelperResumeResult: Equatable, Sendable {
    /// The helper answered active or already active.
    case resumed
    /// A removal or another resume is in progress.
    case busy(String)
    /// The helper refused (its records need manual recovery, or another
    /// refusal), or could not be reached.
    case failed(String)
}

/// How one removal ended, owned by the call that ran it. Messages are the
/// window's own wording.
enum HelperRemovalResult: Equatable, Sendable {
    case removed
    /// Not started: not offered now, a profile has an attempt, or another
    /// removal is running.
    case refused(String)
    /// The helper finished its cleanup but lease records remain for these
    /// profiles (nil: the records could not be read); it stays paused.
    /// `text` is the Helper page's wording for those records.
    case incomplete(profiles: [String]?, text: String)
    case failed(String)
}

/// What a profile's lease cleanup section shows.
struct LeaseCleanupLines: Equatable, Sendable {
    /// Nil when the card's own text says it.
    let headline: String?
    /// For a report; shown on request.
    let details: [String]
}
