import VPNCore
import VPNRuntime

extension AppModel {
    /// IDs are captured when the view presents the form. A stale view must
    /// never submit its answer to a newer prompt in the same profile.
    @discardableResult
    func submitChallenge(
        profileID: ProfileID,
        attemptID: AttemptID,
        promptID: ChallengePromptID,
        response: consuming ChallengeResponse
    ) -> Task<UIMessage?, Never>? {
        guard challengeIsCurrent(profileID, attemptID, promptID), response.promptID == promptID else {
            _ = consume response
            return nil
        }
        let handoff = ChallengeHandoff(response)
        return Task {
            guard let response = handoff.take() else { return .unexpected }
            do {
                try await coordinator.submitChallengeResponse(
                    profileID: profileID, attemptID: attemptID, promptID: promptID, response: response
                )
                return nil
            } catch let error as RuntimeError {
                return .runtime(error)
            } catch {
                return .unexpected
            }
        }
    }

    func cancelChallenge(profileID: ProfileID, attemptID: AttemptID, promptID: ChallengePromptID) async -> UIMessage? {
        guard challengeIsCurrent(profileID, attemptID, promptID) else { return .runtime(.stalePrompt) }
        reconnect.disarm(profileID, onlyIfArmed: attemptID)
        do {
            try await coordinator.cancelChallenge(profileID: profileID, attemptID: attemptID, promptID: promptID)
            return nil
        } catch let error as RuntimeError {
            return .runtime(error)
        } catch {
            return .unexpected
        }
    }

    private func challengeIsCurrent(_ profileID: ProfileID, _ attemptID: AttemptID, _ promptID: ChallengePromptID) -> Bool {
        guard case .waitingForAuthentication(let current, .engineChallenge(let form))? = runtimeStates[profileID] else {
            return false
        }
        return current == attemptID && form.promptID == promptID
    }
}
