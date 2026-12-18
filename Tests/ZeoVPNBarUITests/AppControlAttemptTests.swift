import AppControl
import Foundation
import HelperClient
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #20 M2: the app side of connects that name their attempt, the
/// disconnect of one named attempt, the guarded quit and the lease count of
/// a fresh status.
@Suite("App control: attempt tokens and the guarded quit", .timeLimit(.minutes(1)))
@MainActor
struct AppControlAttemptTests {
    typealias Actions = AppControlActionTests

    static func begin(_ answer: ControlAnswer) -> (ControlStateEvent, String)? {
        guard case .trackedBegin(let state, let attempt)? = answer.frames.first else { return nil }
        return (state, attempt)
    }

    static func ownedStates(_ frames: [ControlResponse]) -> [ControlStateEvent] {
        frames.compactMap { if case .stateEvent(let s) = $0 { s } else { nil } }
    }

    /// Drives `profile` through a tracked connect to an engine challenge.
    static func challenged(_ h: M8UIHarness, _ profile: VPNProfile) async throws -> (ControlAnswer, AttemptID, M8EngineSession) {
        let answer = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: profile.displayName))
        let (_, token) = try #require(Self.begin(answer))
        let attempt = try #require(AttemptID(rawValue: token))
        #expect(await eventually { h.engine.session(attempt) != nil })
        let session = try #require(h.engine.session(attempt))
        let form = try GatewayChallengeUITests.form(promptID: 1)
        session.emit(.authenticationChallenge(form))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        return (answer, attempt, session)
    }

    static func quitAnswer(_ answer: ControlAnswer) -> ControlQuitRefusal.Reason? {
        if case .quitRefused(let refusal)? = answer.frames.first { return refusal.reason }
        return nil
    }

    // MARK: Tracked connect

    @Test("a tracked connect names its attempt first; only that attempt's states and the result carry the token")
    func trackedConnect() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let answer = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let (beginState, token) = try #require(Self.begin(answer))
        #expect(beginState.attempt == nil)
        #expect(beginState.state == "disconnected")
        let attempt = try #require(AttemptID(rawValue: token))
        #expect(await eventually { h.engine.session(attempt) != nil })
        #expect(await eventually { h.model.runtimeStates[a.id]?.attemptID == attempt }, "the token is the attempt the runtime runs")
        try Actions.bringUp(try #require(h.engine.session(attempt)))
        let frames = await Actions.drain(answer)
        let states = Self.ownedStates(frames)
        #expect(!states.isEmpty)
        #expect(states.allSatisfy { $0.attempt == token })
        let result = try #require(Actions.result(frames))
        #expect(result.outcome == .reached)
        #expect(result.attempt == token)
        #expect(result.state.attempt == token)
        await h.model.disconnect(a.id)
    }

    @Test("a tracked connect that fails ends with the token on the result, not on the attempt-less final state")
    func trackedConnectFails() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let answer = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let (_, token) = try #require(Self.begin(answer))
        let attempt = try #require(AttemptID(rawValue: token))
        #expect(await eventually { h.engine.session(attempt) != nil })
        try #require(h.engine.session(attempt)).emit(.exited(status: 1))
        let frames = await Actions.drain(answer)
        let result = try #require(Actions.result(frames))
        #expect(result.outcome == .failed)
        #expect(result.attempt == token)
        #expect(result.state.attempt == nil)
        #expect(Self.ownedStates(frames).allSatisfy { $0.attempt == token })
    }

    @Test("a refused tracked connect names only the requested attempt, which never ran")
    func trackedConnectRefused() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (first, _) = try await Actions.startConnect(h, a)
        let running = try #require(h.model.runtimeStates[a.id]?.attemptID)
        let second = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let (beginState, token) = try #require(Self.begin(second))
        #expect(beginState.attempt == nil, "the begin state describes the other attempt and names none")
        let frames = await Actions.drain(second)
        let result = try #require(Actions.result(frames))
        #expect(result.outcome == .refused)
        #expect(result.attempt == token)
        #expect(result.state.attempt == nil)
        #expect(token != running.rawValue)
        #expect(h.engine.session(try #require(AttemptID(rawValue: token))) == nil)
        #expect(Self.ownedStates(frames).isEmpty)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(first)
    }

    @Test("the plain connect keeps its frames: no token anywhere")
    func plainConnectUnchanged() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Actions.startConnect(h, a)
        guard case .actionBegin? = answer.frames.first else { Issue.record("not actionBegin"); return }
        try Actions.bringUp(session)
        let frames = await Actions.drain(answer)
        #expect(Self.ownedStates(frames).allSatisfy { $0.attempt == nil })
        #expect(Actions.result(frames)?.attempt == nil)
        #expect(Actions.result(frames)?.state.attempt == nil)
        await h.model.disconnect(a.id)
    }

    // MARK: Disconnect of a named attempt

    @Test("disconnect by token after a successful tracked connect ends reached")
    func disconnectByToken() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let connect = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let (_, token) = try #require(Self.begin(connect))
        let attempt = try #require(AttemptID(rawValue: token))
        #expect(await eventually { h.engine.session(attempt) != nil })
        try Actions.bringUp(try #require(h.engine.session(attempt)))
        #expect(Actions.result(await Actions.drain(connect))?.outcome == .reached)

        let answer = h.model.controlAnswer(ControlRequest(operation: .disconnectAttempt, profile: "Profile A", attempt: token))
        guard case .actionBegin? = answer.frames.first else { Issue.record("not actionBegin"); return }
        let result = try #require(Actions.result(await Actions.drain(answer)))
        #expect(result.outcome == .reached)
        #expect(result.attempt == nil)
        #expect(h.model.runtimeStates[a.id]?.attemptID == nil)
    }

    @Test("disconnect of an attempt that is not current is staleAttempt and leaves the current one alone")
    func disconnectStaleToken() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        // No attempt at all.
        let idle = h.model.controlAnswer(ControlRequest(operation: .disconnectAttempt, profile: "Profile A", attempt: AttemptID().rawValue))
        #expect(Actions.result(await Actions.drain(idle))?.outcome == .staleAttempt)

        // An earlier attempt's token while a newer one runs.
        let (first, session) = try await Actions.startConnect(h, a)
        let earlier = try #require(h.model.runtimeStates[a.id]?.attemptID)
        session.emit(.exited(status: 1))
        _ = await Actions.drain(first)
        let (second, _) = try await Actions.startConnect(h, a)
        let current = try #require(h.model.runtimeStates[a.id]?.attemptID)
        #expect(current != earlier)
        let stale = h.model.controlAnswer(ControlRequest(operation: .disconnectAttempt, profile: "Profile A", attempt: earlier.rawValue))
        let result = try #require(Actions.result(await Actions.drain(stale)))
        #expect(result.outcome == .staleAttempt)
        #expect(result.message == AppModel.staleAttemptMessage)
        #expect(h.model.runtimeStates[a.id]?.attemptID == current, "the current attempt is untouched")
        await h.model.disconnect(a.id)
        _ = await Actions.drain(second)
    }

    // MARK: Guarded quit

    @Test("a guarded quit with the one attempt at an engine challenge is accepted; every connect is then refused")
    func guardedQuitAccepted() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, _) = try await Self.challenged(h, a)

        let quit = await h.model.controlGuardedQuit(attempt.rawValue)
        #expect(quit.frames == [.quitAccepted])
        #expect(h.model.controlQuitRequested)
        // The tool's connect and the menu's are both refused from now on.
        let cli = h.model.controlAnswer(ControlRequest(operation: .connect, profile: "Profile B"))
        let refused = try #require(Actions.result(await Actions.drain(cli)))
        #expect(refused.outcome == .refused)
        #expect(refused.message == UIText.runtime(.appQuitting))
        #expect(await h.model.connect(b.id) == .refused(.runtime(.appQuitting)))
        #expect(h.model.runtimeStates[b.id]?.attemptID == nil)
        // A second guarded quit is busy; a plain one joins.
        #expect(Self.quitAnswer(await h.model.controlGuardedQuit(attempt.rawValue)) == .busy)
        #expect(h.model.controlAnswer(ControlRequest(operation: .quit)).frames == [.quitAccepted])
        quit.unsubscribe?()
        #expect(await eventually { terminations == 1 })
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("a guarded quit at a credential prompt is refused as staleAttempt, and connects work again")
    func guardedQuitCredentialPrompt() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let slot = try CredentialSlotDescriptor(id: CredentialSlotID(rawValue: "password")!,
            kind: .password, persistencePolicy: .allowed, label: "Password")
        let h = try await M8UIHarness.make(profiles: [a, b], slots: [slot])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let connect = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let (_, token) = try #require(Self.begin(connect))
        let attempt = try #require(AttemptID(rawValue: token))
        #expect(await eventually {
            if case .waitingForAuthentication(attempt, .credentials) = h.model.runtimeStates[a.id] { true } else { false }
        })
        #expect(Self.quitAnswer(await h.model.controlGuardedQuit(token)) == .staleAttempt)
        #expect(!h.model.controlQuitRequested)
        // The gate reopened: another profile can start an attempt.
        #expect(await h.model.connect(b.id) != .refused(.runtime(.appQuitting)))
        #expect(await eventually { h.model.runtimeStates[b.id]?.attemptID != nil })
        await h.model.disconnect(b.id)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("a guarded quit naming another attempt, or with a second profile active, is staleAttempt")
    func guardedQuitStale() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        #expect(Self.quitAnswer(await h.model.controlGuardedQuit(AttemptID().rawValue)) == .staleAttempt)
        let (other, _) = try await Actions.startConnect(h, b)
        #expect(Self.quitAnswer(await h.model.controlGuardedQuit(attempt.rawValue)) == .staleAttempt)
        #expect(!h.model.controlQuitRequested)
        await h.model.disconnect(b.id)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(other)
        _ = await Actions.drain(connect)
    }

    @Test("a guarded quit while a plain quit is pending is busy")
    func guardedQuitAfterPlainQuit() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        #expect(h.model.controlAnswer(ControlRequest(operation: .quit)).frames == [.quitAccepted])
        #expect(Self.quitAnswer(await h.model.controlGuardedQuit(attempt.rawValue)) == .busy)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("a plain quit accepted during the guarded check wins: the guarded quit is busy and admission stays closed")
    func plainQuitWinsDuringCheck() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        var plain: ControlAnswer?
        h.model.guardedQuitChecked = { plain = h.model.controlAnswer(ControlRequest(operation: .quit)) }
        let guarded = await h.model.controlGuardedQuit(attempt.rawValue)
        #expect(Self.quitAnswer(guarded) == .busy)
        #expect(guarded.unsubscribe == nil)
        #expect(plain?.frames == [.quitAccepted])
        // The guarded quit released its hold; the plain quit keeps admission shut.
        #expect(await h.model.connect(b.id) == .refused(.runtime(.appQuitting)))
        plain?.unsubscribe?()
        #expect(await eventually { terminations == 1 })
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("a guarded quit while another one's check holds the gate is busy; the first then quits")
    func concurrentGuardedQuits() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        h.model.terminateApp = {}
        let (connect, attempt, _) = try await Self.challenged(h, a)
        var second: ControlAnswer?
        h.model.guardedQuitChecked = {
            h.model.guardedQuitChecked = nil
            second = await h.model.controlGuardedQuit(attempt.rawValue)
        }
        let first = await h.model.controlGuardedQuit(attempt.rawValue)
        #expect(second.flatMap(Self.quitAnswer) == .busy, "the gate was held by the first check")
        #expect(first.frames == [.quitAccepted])
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("the commit checks again: an attempt that moved on after the check is staleAttempt and the app stays up", arguments: [
        "authenticated", "exited",
    ])
    func commitRechecks(_ move: String) async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, session) = try await Self.challenged(h, a)
        h.model.guardedQuitChecked = {
            session.emit(move == "exited" ? .exited(status: 1) : .authenticated)
            _ = await eventually {
                // The mirror follows the runtime, so once it moved the runtime has.
                if case .waitingForAuthentication = h.model.runtimeStates[a.id] { false } else { true }
            }
        }
        let quit = await h.model.controlGuardedQuit(attempt.rawValue)
        #expect(Self.quitAnswer(quit) == .staleAttempt)
        #expect(quit.unsubscribe == nil)
        #expect(!h.model.controlQuitRequested)
        try await Task.sleep(for: .milliseconds(50))
        #expect(terminations == 0)
        #expect(await h.model.connect(b.id) != .refused(.runtime(.appQuitting)), "admission reopened")
        #expect(await eventually { h.model.runtimeStates[b.id]?.attemptID != nil })
        await h.model.disconnect(b.id)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("the menu's Quit during a guarded check wins: the guarded quit is busy, and nothing is admitted afterwards")
    func menuQuitDuringCheck() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        h.model.guardedQuitChecked = { h.model.quitFromMenu() }
        let guarded = await h.model.controlGuardedQuit(attempt.rawValue)
        #expect(Self.quitAnswer(guarded) == .busy)
        #expect(terminations == 1, "the menu's Quit terminates at once")
        #expect(await h.model.connect(b.id) == .refused(.runtime(.appQuitting)))
        let cli = h.model.controlAnswer(ControlRequest(operation: .connect, profile: "Profile B"))
        #expect(Actions.result(await Actions.drain(cli))?.outcome == .refused)
        #expect(h.model.runtimeStates[b.id]?.attemptID == nil)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("a tool that gave up during the commit's rescan gets no quit: timedOut, nothing terminates, and connects work again")
    func abandonedDuringCommit() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        // Wanted at the entry and after the check; given up by the commit's
        // own question in the runtime job.
        let asked = AskCounter()
        let quit = await h.model.controlGuardedQuit(attempt.rawValue, stillWanted: { asked.next() < 3 })
        #expect(asked.count == 3)
        #expect(quit.frames == ControlAnswer.refusal(ControlError(.timedOut)).frames)
        #expect(quit.unsubscribe == nil)
        #expect(!h.model.controlQuitRequested)
        try await Task.sleep(for: .milliseconds(50))
        #expect(terminations == 0)
        #expect(await h.model.connect(b.id) != .refused(.runtime(.appQuitting)), "admission reopened")
        #expect(await eventually { h.model.runtimeStates[b.id]?.attemptID != nil })
        await h.model.disconnect(b.id)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("the app's shutdown during a guarded check: the commit is refused, no quitAccepted, and nothing is admitted afterwards")
    func shutDownDuringCheck() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        // A terminate that began elsewhere marks the app as quitting without a
        // pending tool quit, so only the commit's own check can refuse.
        h.model.guardedQuitChecked = { AppControlEndpoint.shutDown(model: h.model, endpoint: nil) }
        let guarded = await h.model.controlGuardedQuit(attempt.rawValue)
        #expect(Self.quitAnswer(guarded) == .busy)
        #expect(!guarded.frames.contains(.quitAccepted))
        #expect(guarded.unsubscribe == nil)
        #expect(!h.model.controlQuitRequested)
        #expect(terminations == 0, "the shutdown's own terminate path quits, not this answer")
        #expect(await h.model.connect(b.id) == .refused(.runtime(.appQuitting)))
        #expect(h.model.runtimeStates[b.id]?.attemptID == nil)
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("the menu's Quit after an accepted guarded quit joins it; a guarded quit after the menu's Quit is busy")
    func menuQuitAndGuardedOrder() async throws {
        let a = try UIFixtures.profile("Profile A")
        let b = try UIFixtures.profile("Profile B")
        let h = try await M8UIHarness.make(profiles: [a, b])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        var terminations = 0
        h.model.terminateApp = { terminations += 1 }
        let (connect, attempt, _) = try await Self.challenged(h, a)
        h.model.quitFromMenu()
        #expect(terminations == 1)
        #expect(Self.quitAnswer(await h.model.controlGuardedQuit(attempt.rawValue)) == .busy)
        #expect(await h.model.connect(b.id) == .refused(.runtime(.appQuitting)))
        await h.model.disconnect(a.id)
        _ = await Actions.drain(connect)
    }

    @Test("after the app's shutdown begins, the menu's and the tool's connects are refused as quitting")
    func shutDownClosesAdmission() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        AppControlEndpoint.shutDown(model: h.model, endpoint: nil)
        #expect(await h.model.connect(a.id) == .refused(.runtime(.appQuitting)))
        let cli = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let result = try #require(Actions.result(await Actions.drain(cli)))
        #expect(result.outcome == .refused)
        #expect(result.message == UIText.runtime(.appQuitting))
        #expect(h.model.runtimeStates[a.id]?.attemptID == nil)
    }

    @Test("after a plain quit is accepted, the tool's and the menu's connects are refused")
    func plainQuitRefusesConnects() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        #expect(h.model.controlAnswer(ControlRequest(operation: .quit)).frames == [.quitAccepted])
        #expect(await h.model.connect(a.id) == .refused(.runtime(.appQuitting)))
        let cli = h.model.controlAnswer(ControlRequest(operation: .connectTracked, profile: "Profile A"))
        let result = try #require(Actions.result(await Actions.drain(cli)))
        #expect(result.outcome == .refused)
        #expect(h.model.runtimeStates[a.id]?.attemptID == nil)
    }

    @Test("the handler routes a guarded quit to the awaited check")
    func handlerRoutesGuardedQuit() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let answer = await AppControlHandler(model: h.model)
            .answer(ControlRequest(operation: .quitGuarded, attempt: AttemptID().rawValue), stillWanted: { true })
        #expect(Self.quitAnswer(answer) == .staleAttempt)
        let abandoned = await AppControlHandler(model: h.model)
            .answer(ControlRequest(operation: .quitGuarded, attempt: AttemptID().rawValue), stillWanted: { false })
        #expect(abandoned.frames == [.error(ControlError(.timedOut))])
        #expect(!h.model.controlQuitRequested)
    }

    // MARK: Leases

    @Test("a fresh status reports the helper's lease count only when its read found the helper ready", arguments: [
        (HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: 2)), 2 as Int?),
        (HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: 0)), 0),
        (AppControlHelperInstallTests.paused, nil),
        (AppControlHelperInstallTests.notRegistered, nil),
    ])
    func freshLeases(_ observation: HelperObservation, _ expected: Int?) async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(observation)
        let handler = AppControlHandler(model: rig.model)
        let fresh = await handler.answer(ControlRequest(operation: .status, refresh: true), stillWanted: { true })
        #expect(AppControlFreshStatusTests.app(fresh)?.helperLeases == expected)
        let plain = await handler.answer(ControlRequest(operation: .status), stillWanted: { true })
        #expect(AppControlFreshStatusTests.app(plain)?.helperLeases == nil, "never from an earlier reading")
    }
}

/// Counts `stillWanted` questions; `next()` returns the 1-based number of the question being asked.
private final class AskCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var asked = 0
    var count: Int { lock.withLock { asked } }
    func next() -> Int { lock.withLock { asked += 1; return asked } }
}
