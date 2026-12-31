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
        guard case .credentials(let profileID, let attemptID) = key.identity else { return nil }
        guard session.accepts(key) else {
            // Only for its notice.
            _ = session.begin(key)
            return nil
        }
        let isOpen = promptIdentity(profileID) == key.identity
        guard isOpen, displayed.contains(slot.id), displayed == Set(promptedSlots(profileID, of: attemptID).map(\.id)) else {
            session.refusePress(ended: !isOpen)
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
        guard session.key == key else { return nil }
        let identity = key.identity, profileID = identity.profileID
        session.clear(.cancelled)
        let emptied = session.key
        let starts = attemptsStarted[profileID, default: 0]
        return Task {
            let refusal = switch identity {
            case .credentials(_, let attemptID): await self.cancelCredentialPrompt(profileID: profileID, attemptID: attemptID)
            case .challenge(_, let attemptID, let promptID):
                await self.cancelChallenge(profileID: profileID, attemptID: attemptID, promptID: promptID)
            }
            guard let refusal else { return }
            session.refuseCancel(emptied, refusal)
            self.reportTyped(CredentialAnswerResult(refusal: refusal), for: profileID, startedAt: starts)
        }
    }
}
