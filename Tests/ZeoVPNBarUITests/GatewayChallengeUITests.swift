import Foundation
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Gateway challenge UI", .timeLimit(.minutes(1)))
@MainActor
struct GatewayChallengeUITests {
    static let text = GatewayAuthFieldName(rawValue: "answer")!
    static let password = GatewayAuthFieldName(rawValue: "password")!
    static let selection = GatewayAuthFieldName(rawValue: "choice")!
    static let hidden = GatewayAuthFieldName(rawValue: "hidden")!
    static let textSentinel = "sentinel-challenge-text-a782"
    static let passwordSentinel = "sentinel-challenge-password-89c1"

    static func form(promptID: UInt32 = 1, error: String? = nil) throws -> GatewayAuthForm {
        try GatewayAuthForm(promptID: ChallengePromptID(rawValue: promptID)!,
            formID: GatewayFormID(rawValue: "_challenge")!, message: "Enter answers", banner: "Banner", errorText: error,
            fields: [
                GatewayAuthForm.Field(name: text, label: "Text answer", kind: .text),
                GatewayAuthForm.Field(name: password, label: "Password answer", kind: .password),
                GatewayAuthForm.Field(name: selection, label: "Choice", kind: .select([
                    GatewayAuthForm.Option(index: 3, label: "Option A"),
                    GatewayAuthForm.Option(index: 7, label: "Option B"),
                ])),
            ])
    }

    static func response(_ form: GatewayAuthForm) -> ChallengeResponse? {
        var entries = [text: textSentinel, password: passwordSentinel, hidden: "sentinel-hidden-b928"]
        var error: ChallengeEntryError?
        let response = ChallengeEntry.take(form: GatewayChallengeDisplay(form), entries: &entries,
                                           selections: [selection: 7], error: &error)
        #expect(error == nil)
        #expect(entries.isEmpty)
        return response
    }

    @Test("the shared builder consumes text and password entries, keeps option indices, and never answers hidden fields")
    func builderAnswers() throws {
        let form = try Self.form()
        guard let response = Self.response(form) else { Issue.record("response missing"); return }
        #expect(response.promptID == form.promptID)
        #expect(response.answeredFields == [Self.text, Self.selection, Self.password].sorted())
        #expect(response.withText(for: Self.text) { $0.elementsEqual(Self.textSentinel.utf8) } == true)
        #expect(response.withText(for: Self.password) { $0.elementsEqual(Self.passwordSentinel.utf8) } == true)
        #expect(response.selection(for: Self.selection) == 7)
        #expect(!response.answeredFields.contains(Self.hidden))
        let handoff = ChallengeHandoff(response)
        guard let moved = handoff.take() else { Issue.record("handoff empty"); return }
        #expect(moved.promptID == form.promptID)
        let second = handoff.take()
        switch consume second {
        case .some: Issue.record("handoff delivered twice")
        case .none: break
        }
    }

    @Test("invalid input is refused before any entry is consumed, and UTF-8 limits count bytes")
    func inputLimits() throws {
        let form = GatewayChallengeDisplay(try Self.form())
        let cases: [(String, ChallengeEntryError?)] = [
            ("", .incomplete), (String(repeating: "é", count: 512), nil),
            (String(repeating: "é", count: 513), .tooLong),
        ]
        for (value, expected) in cases {
            var entries = [Self.text: "answer", Self.password: value]
            let before = entries
            var error: ChallengeEntryError?
            let response = ChallengeEntry.take(form: form, entries: &entries, selections: [:], error: &error)
            #expect(error == expected)
            switch consume response {
            case .some(let response):
                #expect(expected == nil)
                #expect(response.selection(for: Self.selection) == 3)
                #expect(entries.isEmpty)
            case .none:
                #expect(expected != nil)
                #expect(entries == before)
            }
            ChallengeEntry.clear(&entries)
            #expect(entries.isEmpty)
        }
        var entries = [Self.text: "answer", Self.password: "password"]
        let before = entries
        var error: ChallengeEntryError?
        let response = ChallengeEntry.take(form: form, entries: &entries,
                                           selections: [Self.selection: 4], error: &error)
        switch consume response {
        case .some: Issue.record("an unlisted selection was accepted")
        case .none: break
        }
        #expect(error == .invalidSelection)
        #expect(entries == before)
    }

    @Test("two profiles answer independent prompts, a retry replaces its ID, and cancellation stops only its profile")
    func concurrentPrompts() async throws {
        let profiles = try [UIFixtures.profile("Profile A"), UIFixtures.profile("Profile B")]
        let paths = AccFixtures.temporaryPaths()
        defer { try? FileManager.default.removeItem(at: paths.storeDirectory.deletingLastPathComponent()) }
        try await AccFixtures.seed(paths, profiles: profiles)
        let engine = M8EngineAdapter()
        let rig = AccRig.make(paths: paths, adapters: EngineAdapterRegistry(adapters: [engine]))
        await rig.model.start()
        for profile in profiles { await rig.model.connect(profile.id) }
        let first = try #require(await rig.model.coordinator.state(of: profiles[0].id).attemptID)
        let second = try #require(await rig.model.coordinator.state(of: profiles[1].id).attemptID)
        #expect(first != second)
        #expect(await eventually { engine.session(first) != nil && engine.session(second) != nil })
        let a = try #require(engine.session(first))
        let b = try #require(engine.session(second))
        let formA = try Self.form()
        let formB = try Self.form()
        let retry = try Self.form(promptID: 2, error: "Try again")
        a.emit(.authenticationChallenge(formA))
        b.emit(.authenticationChallenge(formB))
        #expect(await rig.wait(profiles[0].id) { $0 == .waitingForAuthentication(first, .engineChallenge(formA)) })
        #expect(await rig.wait(profiles[1].id) { $0 == .waitingForAuthentication(second, .engineChallenge(formB)) })
        for session in [a, b] {
            session.expect(Self.textSentinel, for: Self.text)
            session.expect(Self.passwordSentinel, for: Self.password)
        }
        a.afterSubmit(retry)
        guard let response = Self.response(formA) else { Issue.record("response missing"); return }
        let submitted = rig.model.submitChallenge(profileID: profiles[0].id, attemptID: first,
                                                  promptID: formA.promptID, response: response)
        let task = try #require(submitted)
        #expect(await task.value == nil)
        #expect(await rig.wait(profiles[0].id) { $0 == .waitingForAuthentication(first, .engineChallenge(retry)) })
        #expect(a.receipts.count == 1)
        #expect(a.receipts[0].textMatches == [Self.text: true, Self.password: true])
        #expect(a.receipts[0].selections == [Self.selection: 7])
        #expect(b.receipts.isEmpty)
        #expect(rig.backend.secretOperations.isEmpty)
        #expect(rig.state(profiles[1].id) == .waitingForAuthentication(second, .engineChallenge(formB)))

        // The new prompt cannot receive an old response or cancellation.
        guard let old = Self.response(formA) else { Issue.record("response missing"); return }
        let stale = rig.model.submitChallenge(profileID: profiles[0].id, attemptID: first,
                                              promptID: formA.promptID, response: old)
        #expect(stale == nil)
        #expect(await rig.model.cancelChallenge(profileID: profiles[0].id, attemptID: first,
                                                promptID: formA.promptID) == .runtime(.stalePrompt))
        #expect(a.receipts.count == 1)
        #expect(a.cancellations.isEmpty)
        #expect(await rig.model.cancelChallenge(profileID: profiles[0].id, attemptID: first,
                                                promptID: retry.promptID) == nil)
        #expect(await rig.wait(profiles[0].id) { $0 == .failed(.userCancelled) })
        #expect(a.cancellations == [retry.promptID])
        #expect(b.cancellations.isEmpty)
        #expect(rig.state(profiles[1].id) == .waitingForAuthentication(second, .engineChallenge(formB)))
        await rig.model.disconnect(profiles[1].id)
    }

    @Test("the UI submission restarts the runtime deadline and a stale session response restores the unbounded prompt")
    func phaseTimersAndStaleDelivery() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.storeDirectory.deletingLastPathComponent()) }
        await h.model.connect(profile.id)
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        let session = try #require(h.engine.session(attempt))
        let form = try Self.form()
        session.emit(.authenticationChallenge(form))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        #expect(await eventually { h.clock.pendingSleepers == 0 })
        h.clock.advance(by: .seconds(600))
        #expect(await h.model.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(form)))

        session.afterSubmit(nil, delivery: .stalePrompt)
        guard let response = Self.response(form) else { Issue.record("response missing"); return }
        let task = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                           promptID: form.promptID, response: response)
        let submitted = try #require(task)
        #expect(await submitted.value == .runtime(.stalePrompt))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        #expect(await eventually { h.clock.pendingSleepers == 0 })
        h.clock.advance(by: .seconds(600))
        #expect(await h.model.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(form)))

        session.afterSubmit(nil)
        guard let retry = Self.response(form) else { Issue.record("response missing"); return }
        let retried = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                              promptID: form.promptID, response: retry)
        let retryTask = try #require(retried)
        #expect(await retryTask.value == nil)
        #expect(await eventually { h.clock.pendingSleepers == 1 })
        h.clock.advance(by: .seconds(59))
        #expect(await h.model.coordinator.state(of: profile.id) == .connecting(attempt))
        h.clock.advance(by: .seconds(1))
        #expect(await h.wait(profile.id, for: .failed(.timedOut(.connecting))))
        #expect(session.receipts.count == 2)
        #expect(h.rig.backend.secretOperations.isEmpty)
    }

    @Test("a lagging UI mirror gets stalePrompt or staleAttempt without changing a newer prompt's model messages")
    func staleMirror() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.storeDirectory.deletingLastPathComponent()) }
        await h.model.connect(profile.id)
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        let session = try #require(h.engine.session(attempt))
        let old = try Self.form()
        let new = try Self.form(promptID: 2)
        session.emit(.authenticationChallenge(new))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(new))))
        h.model.profileMessages[profile.id] = .secretTooLong
        h.model.runtimeStates[profile.id] = .waitingForAuthentication(attempt, .engineChallenge(old))
        guard let response = Self.response(old) else { Issue.record("response missing"); return }
        let submitted = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                                promptID: old.promptID, response: response)
        let task = try #require(submitted)
        #expect(await task.value == .runtime(.stalePrompt))
        #expect(h.model.profileMessages[profile.id] == .secretTooLong)
        #expect(session.receipts.isEmpty)
        #expect(await h.model.coordinator.state(of: profile.id) == .waitingForAuthentication(attempt, .engineChallenge(new)))
        h.model.runtimeStates[profile.id] = .waitingForAuthentication(attempt, .engineChallenge(new))
        await h.model.coordinator.disconnect(profileID: profile.id)
        #expect(await h.wait(profile.id, for: .failed(.userCancelled)))
        // Deliberately stale presentation after the runtime has ended.
        h.model.runtimeStates[profile.id] = .waitingForAuthentication(attempt, .engineChallenge(old))
        guard let late = Self.response(old) else { Issue.record("response missing"); return }
        let lateTask = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                               promptID: old.promptID, response: late)
        let lateSubmitted = try #require(lateTask)
        #expect(await lateSubmitted.value == .runtime(.staleAttempt))
        #expect(session.receipts.isEmpty)
        #expect(h.model.profileMessages[profile.id] == .secretTooLong)
    }

    @Test("two submissions from the same presentation deliver only one response")
    func doubleSubmission() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.storeDirectory.deletingLastPathComponent()) }
        await h.model.connect(profile.id)
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        let session = try #require(h.engine.session(attempt))
        let form = try Self.form()
        session.emit(.authenticationChallenge(form))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        guard let first = Self.response(form), let second = Self.response(form) else {
            Issue.record("response missing")
            return
        }
        let firstSubmitted = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                                     promptID: form.promptID, response: first)
        let secondSubmitted = h.model.submitChallenge(profileID: profile.id, attemptID: attempt,
                                                      promptID: form.promptID, response: second)
        let a = try #require(firstSubmitted)
        let b = try #require(secondSubmitted)
        let results = await [a.value, b.value]
        #expect(results.filter { $0 == nil }.count == 1)
        #expect(results.filter { $0 == .runtime(.stalePrompt) }.count == 1)
        #expect(session.receipts.count == 1)
        await h.model.disconnect(profile.id)
    }
}
