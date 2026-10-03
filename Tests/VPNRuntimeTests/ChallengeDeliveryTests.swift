import Foundation
import Testing
import VPNCore
import VPNRuntime

@Suite("Runtime: current challenge, stale answers and phase timers", .timeLimit(.minutes(1)))
struct ChallengeDeliveryTests {
    private func prompted() async throws -> (RuntimeHarness, VPNProfile, AttemptID, FakeEngineSession) {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [])
        let attempt = try await h.coordinator.connect(profileID: profile.id)
        let session = try #require(h.adapter.session(for: attempt))
        session.configureChallenges(delivery: .accepted)
        session.emit(.authenticationChallenge(GatewayAuthFormFixture.challenge))
        try #require(await h.awaitState(profile.id) { $0 == .waitingForAuthentication(attempt, .engineChallenge(GatewayAuthFormFixture.challenge)) })
        return (h, profile, attempt, session)
    }

    private func response(_ prompt: UInt32 = 1) throws -> ChallengeResponse {
        var response = ChallengeResponse(promptID: ChallengePromptID(rawValue: prompt)!)
        try response.setText(SecretBytes(copying: Array("challenge-answer-sentinel".utf8)), for: GatewayAuthFieldName(rawValue: "answer")!)
        return response
    }

    @Test func oldPromptAndMismatchedResponseAreStaleWithoutDelivering() async throws {
        let (h, profile, attempt, session) = try await prompted()
        await #expect(throws: RuntimeError.stalePrompt) {
            try await h.coordinator.submitChallengeResponse(profileID: profile.id, attemptID: attempt,
                promptID: ChallengePromptID(rawValue: 2)!, response: response(2))
        }
        await #expect(throws: RuntimeError.stalePrompt) {
            try await h.coordinator.submitChallengeResponse(profileID: profile.id, attemptID: attempt,
                promptID: ChallengePromptID(rawValue: 1)!, response: response(2))
        }
        await #expect(throws: RuntimeError.stalePrompt) {
            try await h.coordinator.cancelChallenge(profileID: profile.id, attemptID: attempt, promptID: ChallengePromptID(rawValue: 2)!)
        }
        #expect(session.deliveredPrompts.isEmpty)
        #expect(session.cancelledChallengePrompts.isEmpty)
        await h.coordinator.disconnect(profileID: profile.id)
    }

    @Test func userWaitIsUnboundedAndSubmittingRestartsTheAutomatedTimer() async throws {
        let (h, profile, attempt, _) = try await prompted()
        h.clock.advance(by: .seconds(600))
        #expect(await h.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(GatewayAuthFormFixture.challenge)))
        try await h.coordinator.submitChallengeResponse(profileID: profile.id, attemptID: attempt,
            promptID: ChallengePromptID(rawValue: 1)!, response: response())
        #expect(await eventually { h.clock.pendingSleepers == 1 })
        h.clock.advance(by: .seconds(59))
        #expect(await h.coordinator.state(of: profile.id) == .connecting(attempt))
        h.clock.advance(by: .seconds(1))
        #expect(await h.awaitState(profile.id) { $0 == .failed(.timedOut(.connecting)) })
    }

    @Test func aPromptIsClaimedBeforeAwaitAndAReplacementCanArriveDuringDelivery() async throws {
        let (h, profile, attempt, session) = try await prompted()
        let gate = AsyncGate()
        session.configureChallenges(delivery: .accepted, gate: gate)
        let answer = Task {
            try await h.coordinator.submitChallengeResponse(profileID: profile.id, attemptID: attempt,
                promptID: ChallengePromptID(rawValue: 1)!, response: response())
        }
        #expect(await eventually { gate.arrivedCount == 1 })
        await #expect(throws: RuntimeError.stalePrompt) {
            try await h.coordinator.submitChallengeResponse(profileID: profile.id, attemptID: attempt,
                promptID: ChallengePromptID(rawValue: 1)!, response: response())
        }
        let second = try GatewayAuthForm(promptID: ChallengePromptID(rawValue: 2)!, formID: GatewayAuthFormFixture.challenge.formID,
            message: nil, banner: nil, errorText: nil, fields: GatewayAuthFormFixture.challenge.fields)
        session.emit(.authenticationChallenge(second))
        #expect(await h.awaitState(profile.id) { $0 == .waitingForAuthentication(attempt, .engineChallenge(second)) })
        gate.open()
        try await answer.value
        #expect(await h.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(second)))
        #expect(session.deliveredPrompts == [ChallengePromptID(rawValue: 1)!])
        await h.coordinator.disconnect(profileID: profile.id)
    }

    @Test func aSessionRefusalRestoresThePromptAndPausesItsTimer() async throws {
        let (h, profile, attempt, session) = try await prompted()
        session.configureChallenges(delivery: .stalePrompt)
        await #expect(throws: RuntimeError.stalePrompt) {
            try await h.coordinator.submitChallengeResponse(profileID: profile.id, attemptID: attempt,
                promptID: ChallengePromptID(rawValue: 1)!, response: response())
        }
        #expect(await h.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(GatewayAuthFormFixture.challenge)))
        h.clock.advance(by: .seconds(600))
        #expect(await h.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(GatewayAuthFormFixture.challenge)))
        await h.coordinator.disconnect(profileID: profile.id)
    }

    @Test func cancellingTheCurrentPromptEndsAsUserCancelledAndCallsTheSession() async throws {
        let (h, profile, attempt, session) = try await prompted()
        try await h.coordinator.cancelChallenge(profileID: profile.id, attemptID: attempt, promptID: ChallengePromptID(rawValue: 1)!)
        #expect(await h.coordinator.state(of: profile.id) == .failed(.userCancelled))
        #expect(session.cancelledChallengePrompts == [ChallengePromptID(rawValue: 1)!])
        #expect(session.stopCount == 1)
    }

    @Test func anUnexpectedStreamEndFailsImmediately() async throws {
        let (h, profile, _, session) = try await prompted()
        session.finishEvents()
        #expect(await h.awaitState(profile.id) { $0 == .failed(.engineCrashed) })
        #expect(session.stopCount == 1)
    }
}
