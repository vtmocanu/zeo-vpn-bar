import VPNCore
import VPNRuntime

extension AppModel {
    /// The server's question, if `identity` still is what its attempt waits for.
    func question(_ identity: PromptIdentity) -> GatewayChallengeDisplay? {
        guard case .challenge(let profileID, let attemptID, let promptID) = identity,
              case .waitingForAuthentication(attemptID, .engineChallenge(let form))? = runtimeStates[profileID],
              form.promptID == promptID else { return nil }
        return GatewayChallengeDisplay(form)
    }

    /// Submits all answers to the question that `key` showed, from the main
    /// window or the popover. A press that no longer counts sends nothing. After
    /// an `error` nothing was sent either; an answer that is too long stays.
    @discardableResult
    func submitAnswers(
        _ entries: inout [GatewayAuthFieldName: String],
        selections: [GatewayAuthFieldName: UInt8],
        for form: GatewayChallengeDisplay,
        from key: PromptSession.Key,
        in session: PromptSession,
        error: inout ChallengeEntryError?
    ) -> Task<Void, Never>? {
        guard case .challenge(let profileID, let attemptID, let promptID) = key.identity, form.promptID == promptID else { return nil }
        guard session.accepts(key) else {
            // Only for its notice.
            _ = session.begin(key)
            return nil
        }
        func isOpen() -> Bool {
            (session.surface == .popover ? popoverPromptIdentity(profileID) : promptIdentity(profileID)) == key.identity
        }
        func isOffered() -> Bool { session.surface == .window || offersPopoverSignIn(in: session) }
        guard isOpen(), isOffered() else {
            session.refusePress(ended: !isOpen())
            return nil
        }
        // Before `begin`, which in the popover replaces the fields.
        guard let response = ChallengeEntry.take(form: form, entries: &entries, selections: selections, error: &error) else { return nil }
        guard let submission = session.begin(key) else {
            _ = consume response
            return nil
        }
        let starts = attemptsStarted[profileID, default: 0]
        guard let sent = submitChallenge(
            profileID: profileID, attemptID: attemptID, promptID: promptID, response: response,
            maySend: { session.maySend(submission) && isOpen() && isOffered() }
        ) else {
            session.finish(submission, CredentialAnswerResult(refusal: .promptNoLongerActive))
            return nil
        }
        return Task {
            let result = CredentialAnswerResult(refusal: await sent.value)
            session.finish(submission, result)
            self.reportTyped(result, for: profileID, startedAt: starts)
        }
    }

    /// IDs are captured when the view presents the form. A stale view must
    /// never submit its answer to a newer prompt in the same profile. `maySend`
    /// is asked right before the answer leaves; if it says no, it is dropped.
    @discardableResult
    func submitChallenge(
        profileID: ProfileID,
        attemptID: AttemptID,
        promptID: ChallengePromptID,
        response: consuming ChallengeResponse,
        maySend: @escaping @MainActor () -> Bool = { true }
    ) -> Task<UIMessage?, Never>? {
        guard challengeIsCurrent(profileID, attemptID, promptID), response.promptID == promptID else {
            _ = consume response
            return nil
        }
        let handoff = ChallengeHandoff(response)
        return Task {
            guard let response = handoff.take() else { return .unexpected }
            guard maySend() else {
                _ = consume response
                return .signInInterrupted(partlySent: false)
            }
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
