import VPNCore
import VPNRuntime

/// Sign-in in the popover. Each function gets the key that the pressed button
/// was shown with; a press from before the fields were emptied does nothing.
extension AppModel {
    /// Shows a profile's password prompt in the popover. False when that is not
    /// offered or nothing is asked for; the main window is the place then.
    func openPopoverPrompt(_ profileID: ProfileID, in session: PromptSession) -> Bool {
        guard offersPopoverSignIn(in: session), let identity = promptIdentity(profileID), case .credentials = identity else { return false }
        session.show(identity)
        watch(session)
        return true
    }

    /// Closes the popover's prompt when its attempt no longer asks for it, or
    /// sign-in is no longer offered there.
    func followPopoverPrompt(_ session: PromptSession) {
        guard case .credentials(let profileID, _)? = session.identity else { return }
        if !offersPopoverSignIn(in: session) || promptIdentity(profileID) != session.identity { session.show(nil) }
    }

    /// Submits every field of the prompt in one go; all of them must be filled.
    @discardableResult
    func submitPopover(
        _ entries: inout [CredentialSlotID: String],
        for slots: [CredentialSlotDescriptor],
        remember: Set<CredentialSlotID>,
        from key: PromptSession.Key,
        in session: PromptSession
    ) -> Task<Void, Never>? {
        guard session.accepts(key), case .credentials(let profileID, let attemptID) = key.identity else {
            // Only for its notice.
            _ = session.begin(key)
            return nil
        }
        let displayed = Set(slots.map(\.id))
        let isOpen = promptIdentity(profileID) == key.identity
        guard isOpen, offersPopoverSignIn(in: session), displayed == Set(promptedSlots(profileID, of: attemptID).map(\.id)) else {
            session.refusePress(ended: !isOpen)
            return nil
        }
        guard slots.allSatisfy({ entries[$0.id]?.isEmpty == false }) else { return nil }
        // Before `begin`, which replaces the fields.
        let (answers, tooLong) = SecretEntry.takeAll(&entries, for: slots, remember: remember)
        guard tooLong.isEmpty else {
            for slot in tooLong { session.refuse(slot, .secretTooLong) }
            return nil
        }
        guard let submission = session.begin(key) else { return nil }
        let starts = attemptsStarted[profileID, default: 0]
        return Task {
            let result = await self.answerCredentialPrompt(
                profileID: profileID, attemptID: attemptID, displayed: displayed, answers: answers,
                maySend: { session.maySend(submission) }
            )
            session.finish(submission, result)
            self.reportTyped(result, for: profileID, startedAt: starts)
        }
    }

    /// Goes back to the list; the attempt keeps waiting.
    func leavePopoverPrompt(from key: PromptSession.Key, in session: PromptSession) {
        guard session.key == key else { return }
        session.clear(.otherRow)
        session.show(nil)
    }
}
