import Observation
import VPNCore
import VPNRuntime

/// Which prompt a surface shows. Typed text belongs to one of these and is
/// never sent to another.
enum PromptIdentity: Hashable, Sendable {
    case credentials(ProfileID, AttemptID)
    case challenge(ProfileID, AttemptID, ChallengePromptID)

    var profileID: ProfileID {
        switch self {
        case .credentials(let profileID, _), .challenge(let profileID, _, _): return profileID
        }
    }

    var attemptID: AttemptID {
        switch self {
        case .credentials(_, let attemptID), .challenge(_, let attemptID, _): return attemptID
        }
    }
}

/// What one surface shows for its open prompt, without the typed text: that
/// stays in the view, which is keyed by ``Key`` and so starts empty whenever
/// the generation steps.
@MainActor @Observable
final class PromptSession {
    enum Surface: Sendable {
        case popover
        case window
    }

    /// Why typed text has to go, apart from the prompt being replaced.
    enum Trigger: CaseIterable, Sendable {
        case cancelled
        case dismissed
        case otherRow
        case appInactive
        case screenLocked
        case sleep
    }

    struct Key: Hashable, Sendable {
        let identity: PromptIdentity
        let generation: UInt64
    }

    /// One submission; its result is shown only while it is the latest one of
    /// the prompt it was made for.
    struct Submission: Equatable, Sendable {
        fileprivate let identity: PromptIdentity
        fileprivate let number: UInt64
        /// The generation it was made in; for the popover the one after its
        /// fields were emptied.
        fileprivate let generation: UInt64
    }

    private(set) var identity: PromptIdentity?
    private(set) var generation: UInt64 = 0
    /// Why the last submission was refused.
    private(set) var result = CredentialAnswerResult()
    /// Why a press that no longer counts sent nothing. It is about an earlier
    /// prompt or earlier fields, so it is shown beside the prompt, not in it.
    private(set) var notice: UIMessage?
    private var pending: Submission?
    /// Whether the window of this very surface reports its closing.
    var closingIsWatched = false

    @ObservationIgnored let surface: Surface
    /// Makes the system's text editor give up the text it holds.
    @ObservationIgnored private let endEditing: @MainActor () -> Void
    @ObservationIgnored private var submissions: UInt64 = 0

    init(surface: Surface, endEditing: @escaping @MainActor () -> Void) {
        self.surface = surface
        self.endEditing = endEditing
    }

    var key: Key? { identity.map { Key(identity: $0, generation: generation) } }

    /// Says that a press sent nothing, because the prompt has changed since its
    /// button was shown, or has `ended`. The fields stay.
    func refusePress(ended: Bool) {
        notice = ended ? .promptNoLongerActive : .signInInterrupted(partlySent: false)
    }

    /// Refuses one slot before anything is sent, and keeps its field.
    func refuse(_ slot: CredentialSlotID, _ message: UIMessage) {
        result.slots[slot] = message
    }

    /// Shows why Cancel did not work, unless `key` is no longer what is shown.
    func refuseCancel(_ key: Key?, _ message: UIMessage) {
        guard let key, key == self.key else { return }
        result.refusal = message
    }

    /// Whether a submission has not reported back yet.
    var isSubmitting: Bool { pending != nil }

    /// Shows a prompt, or none when it ended. The same prompt again changes
    /// nothing, so that a state update never empties a field.
    func show(_ next: PromptIdentity?) {
        guard next != identity else { return }
        empty()
        identity = next
        // That a press came too late is still worth saying once its prompt has
        // gone; a dismissal or the next prompt ends it.
        if next != nil || notice != .promptNoLongerActive { notice = nil }
        pending = nil
        result = CredentialAnswerResult()
    }

    /// Empties the fields. The main window stays on screen while the user is
    /// in another app, and keeps its text then.
    func clear(_ trigger: Trigger) {
        if surface == .window, trigger == .appInactive || trigger == .dismissed { return }
        notice = nil
        guard identity != nil else { return }
        empty()
    }

    /// Whether a button pressed on what `key` showed may still send. A press
    /// that was queued before the fields were emptied may not.
    func accepts(_ key: Key) -> Bool { key == self.key && !isSubmitting }

    /// Starts a submission from what `key` showed; nil if that is gone, which
    /// the notice then says, or if another one is under way. The popover submits all its fields, so all are
    /// emptied. The window submits one slot and keeps what is typed for others;
    /// the answers to a server's question are all taken before.
    func begin(_ key: Key) -> Submission? {
        guard accepts(key) else {
            if key.identity != identity {
                notice = .promptNoLongerActive
            } else if !isSubmitting {
                notice = .signInInterrupted(partlySent: false)
            }
            return nil
        }
        if surface == .popover { empty() }
        submissions &+= 1
        let submission = Submission(identity: key.identity, number: submissions, generation: generation)
        pending = submission
        notice = nil
        result = CredentialAnswerResult()
        return submission
    }

    /// Asked right before the first value is sent: whatever empties the fields
    /// until then also withdraws the submission.
    func maySend(_ submission: Submission) -> Bool {
        pending == submission && identity == submission.identity && generation == submission.generation
    }

    /// Reports a submission's result. It holds no secret, so it is shown also
    /// after a dismissal, but never at another prompt.
    func finish(_ submission: Submission, _ result: CredentialAnswerResult) {
        guard pending == submission, identity == submission.identity else { return }
        pending = nil
        self.result = result
    }

    private func empty() {
        generation &+= 1
        endEditing()
    }
}
