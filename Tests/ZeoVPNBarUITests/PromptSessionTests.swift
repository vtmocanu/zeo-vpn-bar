import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// When typed text goes, and which button presses and results still count.
@Suite("Prompt session")
@MainActor
struct PromptSessionTests {
    private final class Edits { var ended = 0 }

    private let edits = Edits()
    private let profile = ProfileID()

    private func session(_ surface: PromptSession.Surface) -> PromptSession {
        PromptSession(surface: surface) { [edits] in edits.ended += 1 }
    }

    private func prompt() -> PromptIdentity { .credentials(profile, AttemptID()) }

    @Test("every trigger empties the popover and refuses a press queued before it", arguments: PromptSession.Trigger.allCases)
    func popover(trigger: PromptSession.Trigger) throws {
        let session = session(.popover)
        session.show(prompt())
        let key = try #require(session.key)
        let before = edits.ended
        session.clear(trigger)
        #expect(session.key != key && session.key?.identity == key.identity)
        #expect(edits.ended == before + 1)
        #expect(session.begin(key) == nil && !session.isSubmitting)
        #expect(session.notice == .signInInterrupted(partlySent: false))
        _ = try session.beginNow()
    }

    @Test("the main window keeps its text while the user is in another app, and empties it otherwise",
          arguments: PromptSession.Trigger.allCases)
    func window(trigger: PromptSession.Trigger) throws {
        let session = session(.window)
        session.show(prompt())
        let key = try #require(session.key), before = edits.ended
        session.clear(trigger)
        let kept = trigger == .appInactive || trigger == .dismissed
        #expect((session.key == key) == kept)
        #expect(edits.ended == before + (kept ? 0 : 1))
    }

    @Test("a new prompt or the end of it empties the fields; the same prompt again does not")
    func replaced() throws {
        let session = session(.window)
        let first = prompt()
        session.show(first)
        let key = try #require(session.key), before = edits.ended
        session.show(first)
        #expect(session.key == key && edits.ended == before)

        let promptID = try #require(ChallengePromptID(rawValue: 1))
        let challenge = PromptIdentity.challenge(profile, AttemptID(), promptID)
        session.show(challenge)
        #expect(edits.ended == before + 1)
        // An old button says that its prompt has ended, and not in the new one.
        #expect(session.begin(key) == nil && session.notice == .promptNoLongerActive)
        #expect(session.result == CredentialAnswerResult())
        // Still worth saying when that one ends too; the next prompt ends it.
        session.show(nil)
        #expect(session.notice == .promptNoLongerActive)
        #expect(session.key == nil && edits.ended == before + 2)
        // Back to an identity seen before: still not the old fields.
        session.show(first)
        #expect(session.key != key && session.notice == nil)
    }

    @Test("submitting empties the popover's fields, and only one submission runs at a time")
    func submitting() throws {
        let session = session(.popover)
        session.show(prompt())
        let key = try #require(session.key)
        let submission = try #require(session.begin(key))
        #expect(session.isSubmitting && session.key != key)
        let emptied = try #require(session.key)
        #expect(session.begin(emptied) == nil)
        let refused = CredentialAnswerResult(refusal: .unexpected)
        session.finish(submission, refused)
        #expect(!session.isSubmitting && session.result == refused)
        _ = try session.beginNow()
        #expect(session.result == CredentialAnswerResult())
    }

    @Test("what empties the fields after a submission began also withdraws it until its first value is sent",
          arguments: PromptSession.Trigger.allCases)
    func withdrawn(trigger: PromptSession.Trigger) throws {
        for surface in [PromptSession.Surface.popover, .window] {
            let session = session(surface)
            session.show(prompt())
            let submission = try session.beginNow()
            #expect(session.maySend(submission))
            session.clear(trigger)
            let kept = surface == .window && (trigger == .appInactive || trigger == .dismissed)
            #expect(session.maySend(submission) == kept)
        }
    }

    @Test("submitting one slot in the main window keeps what is typed for another")
    func windowSubmit() throws {
        let session = session(.window)
        session.show(prompt())
        let key = try #require(session.key)
        #expect(session.begin(key) != nil && session.key == key)
    }

    @Test("a result is still shown after a dismissal, but never at another prompt or twice")
    func results() throws {
        let session = session(.popover), refused = CredentialAnswerResult(refusal: .unexpected)
        session.show(prompt())
        let first = try session.beginNow()
        session.clear(.dismissed)
        session.finish(first, refused)
        #expect(session.result == refused)
        session.finish(first, CredentialAnswerResult())
        #expect(session.result == refused)

        let second = try session.beginNow()
        session.show(prompt())
        #expect(!session.isSubmitting)
        session.finish(second, refused)
        #expect(session.result == CredentialAnswerResult())
    }
}

extension PromptSession {
    /// Submits from what is shown right now.
    func beginNow() throws -> Submission {
        let shown = try #require(key)
        return try #require(begin(shown))
    }
}
