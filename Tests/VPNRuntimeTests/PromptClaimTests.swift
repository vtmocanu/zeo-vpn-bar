import CredentialStore
import Testing
import VPNCore
@testable import VPNRuntime

/// One submission at a time answers a credential prompt, and only the prompt
/// its surface displayed.
@Suite("Credential prompt claims", .timeLimit(.minutes(1)))
struct PromptClaimTests {
    private static let second = FakeEngineAdapter.certificatePassphrase
    private static let both: Set<CredentialSlotID> = [login, second]

    private static func waiting() async throws -> (RuntimeHarness, ProfileID, AttemptID) {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login, second])
        let attempt = try await h.coordinator.connect(profileID: a.id)
        #expect(await h.prompted(a.id) == both)
        return (h, a.id, attempt)
    }

    @Test("one submission answers both slots; the claim ends with the prompt")
    func bothSlots() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let claim = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
        try await h.submit(id, attempt, login, claim: claim)
        #expect(await h.prompted(id) == [Self.second])
        try await h.submit(id, attempt, Self.second, claim: claim)
        #expect(await h.prompted(id) == [])
        #expect(h.adapter.session(for: attempt) != nil)
    }

    @Test("a surface may answer one of two displayed slots, and the rest can be claimed afterwards")
    func oneOfTwo() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let first = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
        try await h.submit(id, attempt, login, claim: first)
        await h.coordinator.releasePrompt(profileID: id, attemptID: attempt, claim: first)
        // The first display is out of date now.
        await #expect(throws: RuntimeError.stalePrompt) {
            _ = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
        }
        let next = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: [Self.second])
        try await h.submit(id, attempt, Self.second, claim: next)
        #expect(h.adapter.session(for: attempt) != nil)
    }

    @Test("while one submission holds the prompt, another can neither claim it nor submit to it")
    func secondSurfaceIsRefused() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let claim = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
        await #expect(throws: RuntimeError.promptBeingAnswered) {
            _ = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
        }
        await #expect(throws: RuntimeError.promptBeingAnswered) { try await h.submit(id, attempt, login) }
        #expect(await h.prompted(id) == Self.both)

        // Released with nothing submitted, the whole prompt is open again, and
        // the old claim is worth nothing.
        await h.coordinator.releasePrompt(profileID: id, attemptID: attempt, claim: claim)
        await #expect(throws: RuntimeError.stalePrompt) { try await h.submit(id, attempt, login, claim: claim) }
        let next = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
        // An old release does not take the new claim away.
        await h.coordinator.releasePrompt(profileID: id, attemptID: attempt, claim: claim)
        try await h.submit(id, attempt, login, claim: next)
    }

    @Test("a claim from an ended attempt is refused by the next one, which it does not disturb")
    func staleAttempt() async throws {
        let (h, id, old) = try await Self.waiting()
        let claim = try await h.coordinator.claimPrompt(profileID: id, attemptID: old, displayed: Self.both)
        await h.coordinator.disconnect(profileID: id)
        let new = try await h.coordinator.connect(profileID: id)
        await #expect(throws: RuntimeError.staleAttempt) {
            _ = try await h.coordinator.claimPrompt(profileID: id, attemptID: old, displayed: Self.both)
        }
        await #expect(throws: RuntimeError.stalePrompt) { try await h.submit(id, new, login, claim: claim) }
        #expect(await h.prompted(id) == Self.both)
    }

    @Test("the prompt is given back when its submission ends, fails or is cancelled", arguments: ["ends", "fails", "cancelled"])
    func givenBack(how: String) async throws {
        let (h, id, attempt) = try await Self.waiting()
        let (submitted, continuation) = AsyncStream<Void>.makeStream()
        let submission = Task {
            try await h.coordinator.answeringPrompt(profileID: id, attemptID: attempt, displayed: Self.both) { claim in
                try await h.submit(id, attempt, login, claim: claim)
                continuation.finish()
                switch how {
                case "fails": try await h.submit(id, attempt, login, claim: claim)
                case "cancelled": try await Task.sleep(for: .seconds(40))
                default: break
                }
            }
        }
        for await _ in submitted {}
        if how == "cancelled" {
            await #expect(throws: RuntimeError.promptBeingAnswered) { try await h.submit(id, attempt, Self.second) }
            submission.cancel()
            await #expect(throws: CancellationError.self) { try await submission.value }
        } else if how == "fails" {
            await #expect(throws: RuntimeError.unexpectedSlot) { try await submission.value }
        } else {
            try await submission.value
        }
        #expect(await h.prompted(id) == [Self.second])
        try await h.coordinator.answeringPrompt(profileID: id, attemptID: attempt, displayed: [Self.second]) {
            try await h.submit(id, attempt, Self.second, claim: $0)
        }
        #expect(h.adapter.session(for: attempt) != nil)
    }

    @Test("a caller that is already cancelled submits nothing and leaves the prompt open")
    func cancelledBefore() async throws {
        let (h, id, attempt) = try await Self.waiting()
        let submission = Task {
            while !Task.isCancelled { await Task.yield() }
            try await h.coordinator.answeringPrompt(profileID: id, attemptID: attempt, displayed: Self.both) { _ in
                Issue.record("submitted by a cancelled caller")
            }
        }
        submission.cancel()
        await #expect(throws: CancellationError.self) { try await submission.value }
        _ = try await h.coordinator.claimPrompt(profileID: id, attemptID: attempt, displayed: Self.both)
    }

    @Test("a prompt other than the displayed one is not answered at all")
    func notCalled() async throws {
        let (h, id, attempt) = try await Self.waiting()
        await #expect(throws: RuntimeError.stalePrompt) {
            try await h.coordinator.answeringPrompt(profileID: id, attemptID: attempt, displayed: [login]) { _ in
                Issue.record("submitted to another prompt")
            }
        }
        #expect(await h.prompted(id) == Self.both)
    }

    @Test("the prompt's Cancel ends a waiting attempt, and nothing after the prompt or of a newer attempt")
    func cancel() async throws {
        let (h, id, first) = try await Self.waiting()
        try await h.coordinator.cancelCredentialPrompt(profileID: id, attemptID: first)
        #expect(await h.coordinator.state(of: id) == .failed(.userCancelled))

        let next = try await h.coordinator.connect(profileID: id)
        await #expect(throws: RuntimeError.staleAttempt) {
            try await h.coordinator.cancelCredentialPrompt(profileID: id, attemptID: first)
        }
        #expect(await h.prompted(id) == Self.both)

        try await h.submit(id, next, login)
        try await h.submit(id, next, Self.second)
        await #expect(throws: RuntimeError.invalidPhase) {
            try await h.coordinator.cancelCredentialPrompt(profileID: id, attemptID: next)
        }
        #expect(await h.coordinator.state(of: id).attemptID == next)
    }
}

private extension RuntimeHarness {
    func prompted(_ id: ProfileID) async -> Set<CredentialSlotID> {
        guard case .waitingForAuthentication(_, .credentials(let slots)) = await coordinator.state(of: id) else { return [] }
        return Set(slots)
    }

    func submit(_ id: ProfileID, _ attempt: AttemptID, _ slot: CredentialSlotID, claim: PromptClaim? = nil) async throws {
        try await coordinator.submitCredential(
            profileID: id, attemptID: attempt, slotID: slot, secret: SecretBytes(copying: RuntimeFixtures.secretA),
            remember: false, claim: claim
        )
    }
}
