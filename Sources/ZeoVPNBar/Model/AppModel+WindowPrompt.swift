import VPNCore
import VPNRuntime

extension AppModel {
    /// Submits what is typed for one slot in the main window. `key` and
    /// `displayed` are what the pressed button was shown with. A press that no
    /// longer counts sends nothing, and an entry that is refused here stays in
    /// its field.
    @discardableResult
    func submitTyped(
        _ entry: inout String,
        for slot: CredentialSlotDescriptor,
        remember: Bool,
        displayed: Set<CredentialSlotID>,
        from key: PromptSession.Key,
        in session: PromptSession
    ) -> Task<Void, Never>? {
        guard session.accepts(key), case .credentials(let profileID, let attemptID) = key.identity else {
            // Only for its notice.
            _ = session.begin(key)
            return nil
        }
        guard promptIdentity(profileID) == key.identity else {
            if promptIdentity(profileID) == nil { profileMessages[profileID] = .promptNoLongerActive }
            return nil
        }
        guard displayed.contains(slot.id), displayed == Set(promptedSlots(profileID, of: attemptID).map(\.id)) else {
            session.refusePress()
            return nil
        }
        guard let secret = SecretEntry.take(&entry, maximumBytes: SecretEntry.maximumBytes(for: slot)) else {
            session.refuse(slot.id, .secretTooLong)
            return nil
        }
        let answer = CredentialAnswer(slotID: slot.id, secret: SecretHandoff(secret),
                                      remember: remember && slot.persistencePolicy == .allowed)
        guard let submission = session.begin(key) else { return nil }
        let starts = attemptsStarted[profileID, default: 0]
        return Task {
            let result = await self.answerCredentialPrompt(
                profileID: profileID, attemptID: attemptID, displayed: displayed, answers: [answer],
                maySend: { session.maySend(submission) }
            )
            session.finish(submission, result)
            self.reportTyped(result, for: profileID, startedAt: starts)
        }
    }

    /// Updates the profile's message after a submission. `starts` is how
    /// many attempts the profile had started when it was made: once another
    /// one has started, the message belongs to that one.
    func reportTyped(_ result: CredentialAnswerResult, for profileID: ProfileID, startedAt starts: UInt64) {
        guard attemptsStarted[profileID, default: 0] == starts else { return }
        if result == CredentialAnswerResult() {
            profileMessages[profileID] = nil
        } else if let refusal = result.refusal, promptIdentity(profileID) == nil {
            // The prompt that would show it is gone.
            profileMessages[profileID] = refusal
        }
    }

    /// Cancels the attempt from the prompt that `key` showed.
    @discardableResult
    func cancelTyped(from key: PromptSession.Key, in session: PromptSession) -> Task<Void, Never>? {
        // Not `accepts`: Cancel also works while an answer is on its way.
        guard session.key == key, case .credentials(let profileID, let attemptID) = key.identity else { return nil }
        session.clear(.cancelled)
        let starts = attemptsStarted[profileID, default: 0]
        return Task {
            guard let refusal = await self.cancelCredentialPrompt(profileID: profileID, attemptID: attemptID) else { return }
            self.reportTyped(CredentialAnswerResult(refusal: refusal), for: profileID, startedAt: starts)
        }
    }
}
