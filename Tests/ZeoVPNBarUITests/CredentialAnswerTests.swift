import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// One submission of a whole credential prompt, from two surfaces that may
/// both show it.
@Suite("Credential answers", .timeLimit(.minutes(1)))
@MainActor
struct CredentialAnswerTests {
    private static let slots = FakeEngineAdapter.allSlots

    private static func waiting(policy: CredentialPersistencePolicy = .allowed) async throws -> (UIHarness, ProfileID, AttemptID) {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], policy: policy)
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == slots })
        return (h, a.id, try #require(h.state(a.id)?.attemptID))
    }

    private static func answers(_ slots: [CredentialSlotID], remember: Bool = false) -> [CredentialAnswer] {
        slots.map { CredentialAnswer(slotID: $0, secret: SecretHandoff(SecretBytes(copying: Array(UIFixtures.loginSentinel.utf8))), remember: remember) }
    }

    private static func answer(
        _ h: UIHarness, _ id: ProfileID, _ attempt: AttemptID, displayed: [CredentialSlotID] = slots,
        _ answers: [CredentialAnswer], maySend: @MainActor @Sendable () -> Bool = { true }
    ) async -> CredentialAnswerResult {
        await h.model.answerCredentialPrompt(profileID: id, attemptID: attempt, displayed: Set(displayed), answers: answers, maySend: maySend)
    }

    @Test("one submission answers every slot, and the attempt goes on")
    func allSlots() async throws {
        let (h, id, attempt) = try await Self.waiting()
        #expect(await Self.answer(h, id, attempt, Self.answers(Self.slots)) == CredentialAnswerResult())
        #expect(await eventually { h.engine.session(attempt)?.startedWith.isEmpty == false })
        #expect(Self.slots.allSatisfy { h.model.slotDisplay(id, $0) == .memoryOnly })
        #expect(h.model.profileMessages[id] == nil)
    }

    @Test("of two surfaces submitting at once, one answers and the other is told; no slot is lost")
    func twoSurfaces() async throws {
        let (h, id, attempt) = try await Self.waiting()
        async let one = Self.answer(h, id, attempt, Self.answers(Self.slots))
        async let two = Self.answer(h, id, attempt, Self.answers(Self.slots))
        let results = await [one, two]
        #expect(results.filter { $0 == CredentialAnswerResult() }.count == 1)
        let refusal = results.compactMap(\.refusal).first
        #expect(refusal == .promptNoLongerActive || refusal == .runtime(.promptBeingAnswered))
        #expect(await eventually { h.engine.session(attempt)?.startedWith.isEmpty == false })
        #expect(h.model.profileMessages[id] == nil)
    }

    @Test("a refused slot can be answered again; the accepted one is not asked for twice")
    func oneRefused() async throws {
        let (h, id, attempt) = try await Self.waiting(policy: .forbidden)
        try #require(Self.slots.count > 1)
        let first = Self.slots[0], rest = Array(Self.slots.dropFirst())
        let result = await Self.answer(h, id, attempt, Self.answers([first], remember: true) + Self.answers(rest))
        #expect(result == CredentialAnswerResult(slots: [first: .runtime(.persistenceForbidden)]))
        #expect(await h.awaitState(id) { $0.promptedSlots == [first] })
        #expect(await Self.answer(h, id, attempt, displayed: [first], Self.answers([first])) == CredentialAnswerResult())
        #expect(await eventually { h.engine.session(attempt)?.startedWith.isEmpty == false })
    }

    @Test("the window answers one of the slots it shows, and the prompt goes on with the rest")
    func oneOfSeveral() async throws {
        let (h, id, attempt) = try await Self.waiting()
        #expect(await Self.answer(h, id, attempt, Self.answers([Self.slots[0]])) == CredentialAnswerResult())
        #expect(await h.awaitState(id) { $0.promptedSlots == Array(Self.slots.dropFirst()) })
        // A surface that still shows the first display sends nothing.
        #expect(await Self.answer(h, id, attempt, Self.answers(Self.slots)).refusal == .promptNoLongerActive)
        #expect(h.state(id)?.promptedSlots == Array(Self.slots.dropFirst()))
    }

    @Test("an answer and a Cancel from an earlier attempt's prompt leave the new attempt alone")
    func earlierAttempt() async throws {
        let (h, id, old) = try await Self.waiting()
        #expect(await h.model.cancelCredentialPrompt(profileID: id, attemptID: old) == nil)
        #expect(await h.awaitState(id) { $0 == .failed(.userCancelled) })
        await h.model.connect(id)
        #expect(await h.awaitState(id) { $0.promptedSlots == Self.slots })
        let new = try #require(h.state(id)?.attemptID)
        #expect(new != old)

        let kept = Self.answers(Self.slots)
        #expect(await Self.answer(h, id, old, kept).refusal == .promptNoLongerActive)
        #expect(kept.allSatisfy { $0.secret.take() != nil })
        #expect(await h.model.cancelCredentialPrompt(profileID: id, attemptID: old) == .runtime(.staleAttempt))
        #expect(h.state(id)?.attemptID == new && h.state(id)?.promptedSlots == Self.slots)
    }

    @Test("a submission withdrawn before its first value sends nothing and leaves the prompt open")
    func withdrawn() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let session = PromptSession(surface: .popover) {}
        session.show(.credentials(id, attempt))
        let submission = try session.beginNow()
        session.clear(.dismissed)
        let kept = Self.answers(Self.slots)
        let result = await Self.answer(h, id, attempt, kept) { session.maySend(submission) }
        #expect(result == CredentialAnswerResult(refusal: .signInInterrupted(partlySent: false)))
        #expect(kept.allSatisfy { $0.secret.take() != nil })
        session.finish(submission, result)
        #expect(!session.isSubmitting && session.result == result)
        #expect(await Self.answer(h, id, attempt, Self.answers(Self.slots)) == CredentialAnswerResult())
    }

    @Test("a cancelled submission is neither reported as complete nor as an ended prompt")
    func cancelled() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let task = Task {
            while !Task.isCancelled { await Task.yield() }
            return await Self.answer(h, id, attempt, Self.answers(Self.slots))
        }
        task.cancel()
        #expect(await task.value == CredentialAnswerResult(refusal: .signInInterrupted(partlySent: false)))
        #expect(await Self.answer(h, id, attempt, Self.answers(Self.slots)) == CredentialAnswerResult())
    }

    @Test("cancelled once it holds the prompt but before its first value, it sends nothing")
    func cancelledWithThePrompt() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let task = Task { await Self.answer(h, id, attempt, Self.answers(Self.slots)) {
            withUnsafeCurrentTask { $0?.cancel() }
            return true
        } }
        #expect(await task.value.refusal == .signInInterrupted(partlySent: false))
        #expect(h.state(id)?.promptedSlots == Self.slots)
    }

    @Test("an entry over its limit takes nothing; otherwise the filled entries are taken and emptied")
    func takingEntries() throws {
        let slots = try ["one", "two", "three"].map {
            let id = try #require(CredentialSlotID(rawValue: $0))
            return try CredentialSlotDescriptor(id: id, kind: .password,
                                         persistencePolicy: $0 == "two" ? .forbidden : .allowed, label: "Secret")
        }
        let ids = slots.map(\.id)
        let long = String(repeating: "x", count: SecretEntry.maximumBytes + 1)
        var entries = [ids[0]: "a", ids[1]: long]
        let refused = SecretEntry.takeAll(&entries, for: slots, remember: [])
        #expect(refused.answers.isEmpty && refused.tooLong == [ids[1]])
        #expect(entries == [ids[0]: "a", ids[1]: long])

        entries[ids[1]] = "b"
        let taken = SecretEntry.takeAll(&entries, for: slots, remember: Set(ids))
        #expect(taken.tooLong.isEmpty && taken.answers.map(\.slotID) == [ids[0], ids[1]])
        // Remember is never passed on for a slot that may not be saved.
        #expect(taken.answers.map(\.remember) == [true, false])
        #expect(entries.values.allSatisfy { $0.isEmpty })
    }
}
