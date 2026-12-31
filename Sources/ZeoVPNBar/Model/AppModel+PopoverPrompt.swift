import VPNCore
import VPNRuntime

/// Sign-in in the popover. Each function gets the key that the pressed button
/// was shown with; a press from before the fields were emptied does nothing.
extension AppModel {
    /// The prompt the popover may show for a profile. None while the
    /// profiles cannot be read, also if the last read failed and the earlier
    /// list is still shown: Enter and Answer then open the main window.
    func popoverPromptIdentity(_ profileID: ProfileID) -> PromptIdentity? {
        guard storeStatus == .ready, catalogIsCurrent, profiles.contains(where: { $0.id == profileID }) else { return nil }
        return promptIdentity(profileID)
    }

    /// What to say above each field, for the slots that have something to say.
    func promptExplanations(_ profileID: ProfileID, of attemptID: AttemptID) -> [CredentialSlotID: String] {
        promptedSlots(profileID, of: attemptID).reduce(into: [:]) { $0[$1.id] = promptExplanation(profileID, of: attemptID, $1) }
    }

    /// The warning when a saved entry was not used because what it was saved
    /// for has changed: the server or its pin, or an OpenVPN profile's file or
    /// user name.
    func promptChangeWarning(_ profileID: ProfileID, of attemptID: AttemptID) -> String? {
        guard let details = connectionDetails[profileID], details.attemptID == attemptID, let context = details.credentialPrompt,
              promptedSlots(profileID, of: attemptID).contains(where: { context.reasons[$0.id] == .savedForOtherServer }) else { return nil }
        return context.backend == .openVPN
            ? "The username or the file of this VPN changed. If you did not change it, cancel." : PopoverPromptView.serverChangedText
    }

    /// Shows a profile's prompt in the popover. False when that is not
    /// offered or nothing is asked for; the main window is the place then.
    func openPopoverPrompt(_ profileID: ProfileID, in session: PromptSession) -> Bool {
        guard offersPopoverSignIn(in: session), let identity = popoverPromptIdentity(profileID) else { return false }
        session.show(identity)
        watch(session)
        return true
    }

    /// Closes the popover's prompt when its attempt no longer asks for it, the
    /// profiles can no longer be read, or sign-in is no longer offered there. A
    /// new prompt of the same attempt takes its place, with empty fields.
    func followPopoverPrompt(_ session: PromptSession) {
        guard let shown = session.identity else { return }
        let next = offersPopoverSignIn(in: session) ? popoverPromptIdentity(shown.profileID) : nil
        session.show(next?.attemptID == shown.attemptID ? next : nil)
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
        guard case .credentials(let profileID, let attemptID) = key.identity else { return nil }
        guard session.accepts(key) else {
            // Only for its notice.
            _ = session.begin(key)
            return nil
        }
        let displayed = Set(slots.map(\.id))
        let isOpen = popoverPromptIdentity(profileID) == key.identity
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
                maySend: { session.maySend(submission) && self.popoverPromptIdentity(profileID) == key.identity }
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
