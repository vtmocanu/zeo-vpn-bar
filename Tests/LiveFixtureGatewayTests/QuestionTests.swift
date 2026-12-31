import EngineRunnerProtocol
import Foundation
import LiveFixtureGateway
import Testing
import VPNCore

private func answerBody(_ fields: String) -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\"><auth>\(fields)</auth></config-auth>"
}

/// The slot's reply to the password: its first question, and its cookie.
private func firstQuestion(_ harness: LiveHarness) throws -> (HTTPResponse, String) {
    let form = try #require(try exchange(harness.port, post(initBody)))
    let password = replyBody(username: "fixture-user", password: "fixture-password")
    let next = try #require(try exchange(harness.port, post(password, cookie: try #require(form.loginCookie))))
    return (next, try #require(next.loginCookie))
}

@Suite("Live fixture: slots with more questions", .serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct LiveQuestionTests {
    @Test func theNormalRoleStillServesExactlySlotsAAndB() {
        #expect(LiveGatewayMain.slots == [.slotA, .slotB])
        #expect(LiveGatewayMain.slots.allSatisfy { $0.questions.isEmpty })
        #expect(LiveGatewayMain.slots.map { LiveGatewayOutput.readyLine(slot: $0.name, port: $0.port, pin: "p") } == [
            #"{"event":"ready","pin":"p","port":18443,"slot":"A"}"#,
            #"{"event":"ready","pin":"p","port":18444,"slot":"B"}"#,
        ])
    }

    @Test func theNewSlotsShareNothingWithAAndB() {
        let all = LiveGatewayMain.slots + LiveSlotConfiguration.questionSlots
        #expect(all.count == 4)
        #expect(Set(all.map(\.name)).count == 4)
        #expect(Set(all.map(\.port)).count == 4)
        #expect(Set(all.map(\.splitInclude)).count == 4)
        #expect(Set(all.flatMap { [$0.serverKeyFile, $0.caKeyFile] }).count == 8)
    }

    @Test func slotCAsksTwiceAndTakesEachCodeOnlyForItsQuestion() throws {
        let harness = try LiveHarness(slot: .slotC)
        let (first, cookie) = try firstQuestion(harness)
        #expect(first.body.contains("Enter the first fixture code."))
        let second = try #require(try exchange(harness.port, post(challengeBody(answer: "first-code"), cookie: cookie)))
        #expect(second.sessionToken == nil)
        #expect(second.body.contains("Enter the second fixture code."))
        let next = try #require(second.loginCookie)
        #expect(next != cookie)
        let done = try #require(try exchange(harness.port, post(challengeBody(answer: "second-code"), cookie: next)))
        #expect(done.sessionToken != nil)

        // The first code again, as if it had been kept for the second question.
        let (_, again) = try firstQuestion(harness)
        let asked = try #require(try exchange(harness.port, post(challengeBody(answer: "first-code"), cookie: again)))
        let stale = try #require(try exchange(harness.port, post(challengeBody(answer: "first-code"), cookie: try #require(asked.loginCookie))))
        #expect(stale.sessionToken == nil)
        #expect(stale.body.contains("Login failed."))
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted, .loginRefused])
    }

    @Test func theSecondQuestionCannotBeAnsweredFirst() throws {
        let harness = try LiveHarness(slot: .slotC)
        let (_, cookie) = try firstQuestion(harness)
        let early = try #require(try exchange(harness.port, post(challengeBody(answer: "second-code"), cookie: cookie)))
        #expect(early.sessionToken == nil)
        #expect(early.body.contains("Login failed."))
        #expect(harness.stop() == .requested)
    }

    @Test func oneDeadlineCoversBothQuestions() throws {
        let clock = OffsetClock()
        var limits = testLimits()
        limits.loginMilliseconds = 1_000
        let harness = try LiveHarness(slot: .slotC, limits: limits, clock: clock)
        let (_, cookie) = try firstQuestion(harness)
        let second = try #require(try exchange(harness.port, post(challengeBody(answer: "first-code"), cookie: cookie)))
        clock.advance(milliseconds: 1_001)
        let late = try #require(try exchange(harness.port, post(challengeBody(answer: "second-code"), cookie: try #require(second.loginCookie))))
        #expect(late.sessionToken == nil)
        #expect(late.body.contains("Login failed."))
        #expect(harness.stop() == .requested)
    }

    @Test("slot D takes only the right choice with the code", arguments: [
        ("<method>message</method><code>fixture-code</code>", true),
        ("<method>token</method><code>fixture-code</code>", false),
        ("<method>message</method><method>message</method><code>fixture-code</code>", false),
        ("<method>message</method><code>wrong-code</code>", false),
        ("<code>fixture-code</code>", false),
        ("<password>fixture-password</password><method>message</method><code>fixture-code</code>", false),
    ])
    func slotD(fields: String, accepted: Bool) throws {
        let harness = try LiveHarness(slot: .slotD)
        let (question, cookie) = try firstQuestion(harness)
        #expect(question.body.contains("<select name=\"method\""))
        let reply = try #require(try exchange(harness.port, post(answerBody(fields), cookie: cookie)))
        #expect((reply.sessionToken != nil) == accepted)
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [accepted ? .loginAccepted : .loginRefused])
    }
}

@Suite("Live fixture: the real runner and more questions", .serialized, .offCooperativePool, .timeLimit(.minutes(2)))
struct LiveQuestionRealRunnerTests {
    @Test func twoQuestionsArriveAsTwoPrompts() throws {
        let harness = try LiveHarness(slot: .slotC, limits: patientLimits())
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password")
        guard case .form(let first) = try auth.step() else { Issue.record("expected the first question"); return }
        #expect(first.message == "Enter the first fixture code.")
        try auth.answer(first, field: "code", with: "first-code")
        guard case .form(let second) = try auth.step() else { Issue.record("expected the second question"); return }
        #expect(second.message == "Enter the second fixture code.")
        #expect(second.promptID != first.promptID)
        #expect(second.fields.map(\.name) == first.fields.map(\.name))
        try auth.answer(second, field: "code", with: "second-code")
        guard case .cookie = try auth.step() else { Issue.record("expected a session"); return }
        try auth.finish()
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted])
    }

    @Test func aChoiceListArrivesWithItsLabelsAndTheChoiceIsSent() throws {
        let harness = try LiveHarness(slot: .slotD, limits: patientLimits())
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password")
        guard case .form(let form) = try auth.step() else { Issue.record("expected the question"); return }
        let list = try #require(form.fields.first { $0.name.rawValue == "method" })
        guard case .select(let options) = list.kind else { Issue.record("expected a choice list"); return }
        #expect(options.map(\.label) == ["Fixture token", "Fixture message", "Fixture call"])
        var response = ChallengeResponse(promptID: form.promptID)
        try response.setSelection(1, for: list.name)
        try response.setText(secret("fixture-code"), for: #require(GatewayAuthFieldName(rawValue: "code")))
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(response)), to: auth.app, stream: .appToAuth)
        guard case .cookie = try auth.step() else { Issue.record("expected a session"); return }
        try auth.finish()
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted])
    }
}
