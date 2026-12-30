import VPNCore
import VPNRuntime

extension AppModel {
    /// Submits what is typed for one slot in the main window. `key` is what the
    /// pressed button was shown with. A press that no longer counts sends
    /// nothing, and an entry that is refused here stays in its field.
    @discardableResult
    func submitTyped(
        _ entry: inout String,
        for slot: CredentialSlotDescriptor,
        remember: Bool,
        from key: PromptSession.Key,
        in session: PromptSession
    ) -> Task<Void, Never>? {
        guard session.accepts(key), case .credentials(let profileID, let attemptID) = key.identity else {
            // Only for its notice.
            _ = session.begin(key)
            return nil
        }
        guard let secret = SecretEntry.take(&entry, maximumBytes: SecretEntry.maximumBytes(for: slot)) else {
            session.refuse(slot.id, .secretTooLong)
            return nil
        }
        let answer = CredentialAnswer(slotID: slot.id, secret: SecretHandoff(secret),
                                      remember: remember && slot.persistencePolicy == .allowed)
        guard let submission = session.begin(key) else { return nil }
        let displayed = Set(promptedSlots(profileID, of: attemptID).map(\.id))
        return Task {
            let result = await self.answerCredentialPrompt(
                profileID: profileID, attemptID: attemptID, displayed: displayed, answers: [answer],
                maySend: { session.maySend(submission) }
            )
            session.finish(submission, result)
            if result == CredentialAnswerResult() {
                self.profileMessages[profileID] = nil
            } else if let refusal = result.refusal, self.promptIdentity(profileID) == nil {
                // The prompt that would show it is gone, and no other is open.
                self.profileMessages[profileID] = refusal
            }
        }
    }

    /// Cancels the attempt from the prompt that `key` showed.
    @discardableResult
    func cancelTyped(from key: PromptSession.Key, in session: PromptSession) -> Task<Void, Never>? {
        // Also while an answer is on its way, so only the identity counts.
        guard session.identity == key.identity, case .credentials(let profileID, let attemptID) = key.identity else { return nil }
        session.clear(.cancelled)
        return Task {
            guard let refusal = await self.cancelCredentialPrompt(profileID: profileID, attemptID: attemptID),
                  self.promptIdentity(profileID) == nil else { return }
            self.profileMessages[profileID] = refusal
        }
    }
}
