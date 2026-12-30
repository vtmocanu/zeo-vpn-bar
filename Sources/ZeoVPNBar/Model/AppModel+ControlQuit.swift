import AppControl
import ProfileStore
import VPNCore
import VPNRuntime

/// `zeovpn quit` (PRD #19): the menu's Quit, from the command line, and
/// `zeovpn quit --expect-attempt` (PRD #20), the same quit only while one
/// named attempt is the app's only activity.
extension AppModel {
    /// Answers first, then quits through the same terminate path as the
    /// menu, so waiting commands and follows end as they do for the menu's
    /// Quit. The server calls `unsubscribe` once the answer frame has been
    /// written, so the terminate is requested only after the tool has its
    /// answer. A request while a quit is pending joins it.
    ///
    /// From acceptance on, the runtime admits no new attempt, from the menu
    /// or the tool: nothing can start between this answer and the terminate.
    func controlQuit() -> ControlAnswer {
        guard acceptQuit() else { return ControlAnswer(frames: [.quitAccepted]) }
        return acceptedQuit()
    }

    /// What Quit in the popover and in the app's menu asks first, or nil when
    /// it quits at once. Never asked for `zeovpn quit`, a logout, a restart or
    /// a shutdown: those do not come through either button. The setting is
    /// about the VPNs only, not about unsaved changes.
    var quitQuestion: String? {
        if let question = dependencies.quitQuestion { return question() }
        var losses: [String] = []
        if localPreferences?.isOn(.confirmQuitWhileConnected) ?? AppPreference.confirmQuitWhileConnected.defaultValue {
            let names = connectedProfiles.map { DisplayText.sanitize($0.displayName) }
            if !names.isEmpty { losses.append("This disconnects " + names.joined(separator: ", ") + ".") }
        }
        if hasUnsavedChanges { losses.append("Any unsaved changes will be lost.") }
        return losses.isEmpty ? nil : (["Quit Zeo VPN Bar?"] + losses).joined(separator: " ")
    }

    /// The same about the connections alone, by number, for a place that must
    /// not show whose they are. Whatever the setting says: the user cannot see
    /// there that they are connected.
    var quitQuestionAboutNumber: String? {
        let count = connectedProfiles.count
        guard count > 0 else { return nil }
        return "Quit Zeo VPN Bar? This disconnects \(count == 1 ? "one" : "\(count)") of your own VPNs."
    }

    private var connectedProfiles: [VPNProfile] { profiles.filter { runtimeStates[$0.id]?.isConnected == true } }

    /// Quit in the app's own menu. Without a question it quits as macOS would
    /// have done. False, with nothing changed, when the question is due but a
    /// dialog covers the place that would show it.
    func quitFromAppMenu(questionIsCovered: Bool) -> Bool {
        guard quitQuestion != nil else {
            terminateApp()
            return true
        }
        guard !questionIsCovered else { return false }
        if let sheet = quitSheets.last { sheet.rememberFocus() } else { opensMainWindow = true }
        asksToQuit = true
        return true
    }

    /// An open form would lose something that was typed or chosen in it.
    var hasUnsavedChanges: Bool { quitSheets.contains(where: \.hasUnsavedChanges) }

    /// The menu's Quit: the same acceptance as `zeovpn quit`, so a guarded
    /// quit's check in progress loses to it and nothing is admitted after
    /// it, then the terminate at once.
    func quitFromMenu() {
        acceptQuit()
        terminateApp()
    }

    /// The one acceptance path for a plain quit (menu or tool): the quit is
    /// pending from now on and the runtime admits no new attempt. False when
    /// a quit was already pending.
    @discardableResult
    func acceptQuit() -> Bool {
        coordinator.markQuitting()
        reconnect.disarmAll()
        notifications.shutDown()
        guard !controlQuitRequested else { return false }
        controlQuitRequested = true
        return true
    }

    /// Quits only if `token` names the one attempt any profile has, waiting
    /// for an engine's sign-in challenge, with every other profile
    /// disconnected or failed and no cleanup owed or deletion under way.
    /// Refused `busy` while another quit is pending or a helper removal holds
    /// the connect gate, and `staleAttempt` otherwise; a refused quit leaves
    /// the app running and admitting connects as before.
    ///
    /// The runtimes' check awaits, so a plain quit can be accepted
    /// meanwhile: the pending flag is read again on the main actor, and the
    /// commit itself fails once any quit has marked the app, so only one of
    /// the two is ever accepted. The commit checks every runtime again and
    /// the named attempt's state in the same runtime job that marks the app
    /// as quitting; an attempt that moved on since the check is
    /// `staleAttempt` and the app keeps running. A tool that gave up waiting
    /// is asked about last in that same job, right before the mark: it gets
    /// no quit and the app keeps running. One that gives up after the mark
    /// gets `timedOut` while the app quits; the tool reports that as
    /// unconfirmed (exit 75), never as a refusal.
    func controlGuardedQuit(_ token: String, stillWanted: @escaping @Sendable () -> Bool = { true }) async -> ControlAnswer {
        guard stillWanted() else { return .refusal(ControlError(.timedOut)) }
        guard !controlQuitRequested else { return Self.quitRefused(.busy) }
        guard let attempt = AttemptID(rawValue: token), attempt.rawValue == token else {
            return Self.quitRefused(.staleAttempt)
        }
        switch await coordinator.beginGuardedQuit(expected: attempt) {
        case .busy:
            return Self.quitRefused(.busy)
        case .staleAttempt:
            return Self.quitRefused(.staleAttempt)
        case .ready(let hold):
            await guardedQuitChecked?()
            // A tool that gave up while the runtimes were read gets no quit.
            guard stillWanted() else {
                coordinator.endGuardedQuit(hold)
                return .refusal(ControlError(.timedOut))
            }
            // A plain quit accepted during the check wins; this one is busy.
            // Releasing the hold cannot reopen admission: that quit already
            // marked the app as quitting.
            guard !controlQuitRequested else {
                coordinator.endGuardedQuit(hold)
                return Self.quitRefused(.busy)
            }
            switch await coordinator.commitGuardedQuit(hold, stillWanted: stillWanted) {
            case .accepted:
                reconnect.disarmAll()
                notifications.shutDown()
                // A plain quit answered while the commit ran found the app
                // already quitting and requested its own terminate; this one
                // joins it.
                guard !controlQuitRequested else { return ControlAnswer(frames: [.quitAccepted]) }
                controlQuitRequested = true
                return acceptedQuit()
            case .staleAttempt:
                return Self.quitRefused(.staleAttempt)
            case .withdrawn:
                return .refusal(ControlError(.timedOut))
            case .busy:
                coordinator.endGuardedQuit(hold)
                return Self.quitRefused(.busy)
            }
        }
    }

    private func acceptedQuit() -> ControlAnswer {
        ControlAnswer(frames: [.quitAccepted], unsubscribe: { [weak self] in
            Task { @MainActor in self?.terminateApp() }
        })
    }

    static func quitRefused(_ reason: ControlQuitRefusal.Reason) -> ControlAnswer {
        let message = switch reason {
        case .busy: "Another quit or a helper removal is under way; the app keeps running."
        case .staleAttempt:
            "That attempt is not the only activity waiting for a sign-in answer; the app keeps running."
        }
        return ControlAnswer(frames: [.quitRefused(ControlQuitRefusal(reason: reason, message: message))])
    }
}
