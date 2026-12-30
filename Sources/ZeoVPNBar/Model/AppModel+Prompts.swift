import VPNCore
import VPNRuntime

extension AppModel {
    /// The prompt an attempt shows right now, or none.
    func promptIdentity(_ profileID: ProfileID) -> PromptIdentity? {
        guard case .waitingForAuthentication(let attemptID, let prompt)? = runtimeStates[profileID] else { return nil }
        switch prompt {
        case .credentials: return .credentials(profileID, attemptID)
        case .engineChallenge(let form): return .challenge(profileID, attemptID, form.promptID)
        }
    }

    /// The popover takes sign-in text only if it can be emptied before sleep and
    /// whenever the window that shows `session` closes. Otherwise Enter opens the main window, as
    /// Answer always does.
    func offersPopoverSignIn(in session: PromptSession) -> Bool {
        popoverSignInIsProven && sleepIsReported && session.closingIsWatched
    }

    /// Lets a surface's session hear about a lock or sleep, as long as it exists.
    func watch(_ session: PromptSession) {
        promptSessions.removeAll { $0.session == nil || $0.session === session }
        promptSessions.append(WeakPromptSession(session: session))
    }

    /// Empties what is typed on every surface.
    func emptyTypedText(for event: SystemPauseObserver.Event) {
        let trigger: PromptSession.Trigger = switch event {
        case .screenLocked: .screenLocked
        case .sleep: .sleep
        }
        for entry in promptSessions { entry.session?.clear(trigger) }
    }
}

struct WeakPromptSession {
    weak var session: PromptSession?
}
