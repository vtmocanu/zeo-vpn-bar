import HelperClient
import VPNCore
import VPNRuntime

extension AppModel {
    /// Reads the helper status. Called on start, on app activation, after a
    /// registration request, from Check again, and when a connection attempt
    /// settles (connected, failed, disconnected or cleanup pending); never on
    /// a timer. A removal phase is laid over what the helper reports. Reads
    /// can overlap; a reply is dropped when a newer read's reply has already
    /// been applied, so an older lease count never replaces a newer one,
    /// and otherwise the caller's own reply is applied before it returns.
    func refreshHelperStatus() async {
        helperStatusReadGeneration &+= 1
        let generation = helperStatusReadGeneration
        let observation = await dependencies.helperStatusSource.observe()
        guard generation > helperStatusAppliedGeneration else { return }
        helperStatusAppliedGeneration = generation
        let resolved = HelperStatus.resolve(registration: observation.registration, probe: observation.probe)
        // Manual recovery ends when the helper is ready or explicitly not
        // registered. A transient notFound or unreachable read preserves the
        // phase for the next paused read.
        if helperRemovalPhase == .needsAttention(.manualRecovery),
           Self.endsManualRecovery(resolved, registration: observation.registration) {
            helperRemovalPhase = nil
        }
        helperStatus = HelperStatus.overlay(resolved, phase: helperRemovalPhase)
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
    }

    func performHelperAction(_ action: HelperAction) async {
        guard helperStatus.actions.contains(action) else { return }
        switch action {
        case .installHelper:
            let result = await dependencies.helperStatusSource.register()
            helperMessage = result == .failed ? .helperRegistrationFailed : nil
            await refreshHelperStatus()
        case .openSystemSettings:
            dependencies.helperStatusSource.openSystemSettings()
        case .checkAgain:
            helperMessage = nil
            await refreshHelperStatus()
        case .removeHelper, .retryRemoval:
            await removeHelper(ledgerPolicy: .requireEmpty)
        case .removeAnyway:
            await removeHelper(ledgerPolicy: .proceedWithOutstanding)
        case .resumeHelper:
            await resumeHelper()
        }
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
                headline: "The helper lease of the last connection was not released.",
                details: summary.failures.map(UIText.cleanupFailure)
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
        if case .ready = resolved { return true }
        return registration == .notRegistered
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

    private func removeHelper(ledgerPolicy: HelperRemovalLedgerPolicy) async {
        guard helperRemovalPhase != .removing else {
            helperMessage = .helperRemovalBusy
            return
        }
        let previous = helperRemovalPhase
        helperRemovalPhase = .removing
        helperMessage = nil
        helperStatus = .removing

        // The runtime closes its removal gate before it reports the profiles
        // with an attempt, so no connect that already passed the UI's check
        // can gain an attempt unseen. The gate stays closed until this removal
        // ends; it is reopened before the phase changes, so a later removal
        // cannot begin while this one still holds the gate, and the token
        // keeps this removal from reopening a gate a later one closed.
        guard let (token, active) = await coordinator.beginHelperRemoval() else {
            // Another removal holds the runtime's gate.
            helperRemovalPhase = previous
            helperMessage = .helperRemovalBusy
            await refreshHelperStatus()
            return
        }
        guard active.isEmpty else {
            await coordinator.endHelperRemoval(token)
            helperRemovalPhase = previous
            helperMessage = .helperRemovalBlocked(profiles: names(of: active))
            await refreshHelperStatus()
            return
        }

        let hooks = HelperRemovalHooks(
            drainLedger: { [weak self] in await self?.drainLeaseLedger() ?? .outstanding },
            afterServiceCall: { [weak self] in await self?.refreshHelperStatus() }
        )
        let outcome = await dependencies.helperRemoval.remove(ledgerPolicy: ledgerPolicy, hooks: hooks)
        await coordinator.endHelperRemoval(token)
        await finishRemoval(outcome, previous: previous)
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

    private func finishRemoval(_ outcome: HelperRemovalOutcome, previous: HelperRemovalPhase?) async {
        switch outcome {
        case .removed:
            helperRemovalPhase = nil
        case .busy:
            helperRemovalPhase = previous
            helperMessage = .helperRemovalBusy
        case .needsAttention(let attention):
            helperRemovalPhase = .needsAttention(HelperRemovalProblem(attention))
        case .ledgerOutstanding:
            if let intents = try? await profileStore.leaseIntents() {
                var ids: [ProfileID] = []
                for intent in intents where !ids.contains(intent.profileID) {
                    ids.append(intent.profileID)
                }
                helperRemovalPhase = .incomplete(ids)
            } else {
                helperRemovalPhase = .incomplete(nil)
            }
        case .cleanupIncomplete(let failed, let remaining):
            helperRemovalPhase = nil
            helperMessage = .helperRemovalCleanupFailed(failedLeases: failed, attemptsRemaining: remaining)
        case .helperRefused(let code, let remaining):
            helperRemovalPhase = nil
            helperMessage = .helperRemovalRefused(code, attemptsRemaining: remaining)
        case .helperUnreachable(let failure):
            helperRemovalPhase = nil
            helperMessage = .helperUnreachable(failure)
        case .gateRefused:
            helperRemovalPhase = nil
            helperMessage = .helperRemovalNotConfirmed
        case .serviceUnregisterFailed:
            helperRemovalPhase = nil
            helperMessage = .helperRemovalServiceFailed
        }
        await refreshHelperStatus()
        await reloadCleanupLists()
    }

    private func resumeHelper() async {
        guard helperRemovalPhase != .removing else {
            helperMessage = .helperRemovalBusy
            return
        }
        switch await dependencies.helperRemoval.resume() {
        case .resumed:
            helperRemovalPhase = nil
            helperMessage = nil
        case .busy:
            helperMessage = .helperRemovalBusy
        case .needsManualRecovery:
            helperRemovalPhase = .needsAttention(.manualRecovery)
            helperMessage = nil
        case .helperRefused(let code):
            helperMessage = .helperResumeRefused(code)
        case .helperUnreachable(let failure):
            helperMessage = .helperUnreachable(failure)
        }
        await refreshHelperStatus()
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

/// What a profile's lease cleanup section shows.
struct LeaseCleanupLines: Equatable, Sendable {
    let headline: String
    let details: [String]
}
