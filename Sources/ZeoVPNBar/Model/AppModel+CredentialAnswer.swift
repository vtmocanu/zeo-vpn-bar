import VPNCore
import VPNRuntime

/// One typed value on its way to the runtime.
struct CredentialAnswer: Sendable {
    let slotID: CredentialSlotID
    let secret: SecretHandoff
    let remember: Bool
}

/// Why a submission, or some of its slots, was refused. Empty when all of it
/// was accepted. Returned to the surface that asked and to nobody else.
struct CredentialAnswerResult: Equatable, Sendable {
    /// Ended the whole submission.
    var refusal: UIMessage?
    /// Slots that can be answered again.
    var slots: [CredentialSlotID: UIMessage] = [:]
}

extension AppModel {
    /// Answers the credential prompt of `attemptID` in one go: no other surface
    /// can answer it in between. `displayed` is every slot the surface showed,
    /// also when it answers fewer. Nothing is sent when the prompt is another
    /// one by now, or `maySend` says no once this submission holds the prompt.
    /// Secrets that are not sent are dropped unread.
    func answerCredentialPrompt(
        profileID: ProfileID,
        attemptID: AttemptID,
        displayed: Set<CredentialSlotID>,
        answers: [CredentialAnswer],
        maySend: @MainActor @Sendable () -> Bool
    ) async -> CredentialAnswerResult {
        let coordinator = coordinator
        do {
            return try await coordinator.answeringPrompt(
                profileID: profileID, attemptID: attemptID, displayed: displayed
            ) { claim in
                guard await maySend() else { return CredentialAnswerResult(refusal: .signInInterrupted(partlySent: false)) }
                var result = CredentialAnswerResult(), accepted = false
                for answer in answers {
                    guard !Task.isCancelled else {
                        result.refusal = .signInInterrupted(partlySent: accepted)
                        return result
                    }
                    guard let secret = answer.secret.take() else { continue }
                    do {
                        try await coordinator.submitCredential(
                            profileID: profileID, attemptID: attemptID, slotID: answer.slotID,
                            secret: secret, remember: answer.remember, claim: claim
                        )
                        accepted = true
                        if !answer.remember { await self.markMemoryOnly(profileID, attemptID, answer.slotID) }
                    } catch let error as RuntimeError where error.endsPrompt {
                        // "Nothing was sent" is true only before the first one.
                        result.refusal = accepted ? .runtime(error) : .promptNoLongerActive
                        return result
                    } catch let error as RuntimeError {
                        result.slots[answer.slotID] = .runtime(error)
                    }
                }
                return result
            }
        } catch let error as RuntimeError {
            return CredentialAnswerResult(refusal: error.endsPrompt ? .promptNoLongerActive : .runtime(error))
        } catch is CancellationError {
            // Thrown only before the first value.
            return CredentialAnswerResult(refusal: .signInInterrupted(partlySent: false))
        } catch {
            return CredentialAnswerResult(refusal: .unexpected)
        }
    }

    /// Cancels the attempt from its credential prompt, also while an answer is
    /// on its way. An attempt that has moved on is left alone; the reason is
    /// returned.
    func cancelCredentialPrompt(profileID: ProfileID, attemptID: AttemptID) async -> UIMessage? {
        do {
            try await coordinator.cancelCredentialPrompt(profileID: profileID, attemptID: attemptID)
            // Only now: an attempt that was not cancelled keeps its reconnect,
            // and one the user cancelled is never retried.
            reconnect.disarm(profileID, onlyIfArmed: attemptID)
            return nil
        } catch let error as RuntimeError {
            return .runtime(error)
        } catch {
            return .unexpected
        }
    }

    private func markMemoryOnly(_ profileID: ProfileID, _ attemptID: AttemptID, _ slotID: CredentialSlotID) {
        guard runtimeStates[profileID]?.attemptID == attemptID else { return }
        memoryOnly.insert(MemoryOnlyCredential(profileID: profileID, attemptID: attemptID, slotID: slotID))
    }
}

private extension RuntimeError {
    /// The displayed prompt is gone; no slot of it can be answered again.
    var endsPrompt: Bool {
        switch self {
        case .staleAttempt, .invalidPhase, .stalePrompt, .profileDeletionInProgress, .profileNotFound: return true
        default: return false
        }
    }
}
