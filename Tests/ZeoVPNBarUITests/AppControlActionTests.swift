import AppControl
import Foundation
import PrivilegedIPC
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #8 M2: `zeovpn connect` and `disconnect` take the menu's own gates and
/// calls, follow only the attempt they own, and end with one final result.
@Suite("App control: connect and disconnect", .timeLimit(.minutes(1)))
@MainActor
struct AppControlActionTests {
    static func line(_ text: String) -> EngineDiagnosticLine { EngineDiagnosticLine(rawValue: text)! }

    /// Every frame of an action answer: the immediate ones, then the stream
    /// up to and including the result.
    /// The bound matches `eventually`: a parallel main-actor suite may hold
    /// the actor for seconds on purpose (the quit test does).
    static func drain(_ answer: ControlAnswer, timeout: TimeInterval = 30) async -> [ControlResponse] {
        var frames = answer.frames
        guard let queue = answer.follow else { return frames }
        let limit = Date(timeIntervalSinceNow: timeout)
        while Date() < limit {
            // Yield so the model's own tasks (the connect call, the event
            // drain) run between reads.
            await Task.yield()
            switch queue.next(timeout: 0.05) {
            case .frame(let frame):
                frames.append(frame)
                if case .actionResult = frame { return frames }
            case .event(let event): frames.append(.logEvent(event))
            case .finished: return frames
            case .timedOut:
                try? await Task.sleep(for: .milliseconds(20))
            }
        }
        return frames
    }

    /// Frames until one matches, or the deadline; leaves the rest queued.
    static func drain(_ answer: ControlAnswer, until stop: (ControlResponse) -> Bool, timeout: TimeInterval = 30) async -> [ControlResponse] {
        var frames: [ControlResponse] = []
        guard let queue = answer.follow else { return frames }
        let limit = Date(timeIntervalSinceNow: timeout)
        while Date() < limit {
            await Task.yield()
            switch queue.next(timeout: 0.05) {
            case .frame(let frame):
                frames.append(frame)
                if stop(frame) { return frames }
            case .event(let event): frames.append(.logEvent(event))
            case .finished: return frames
            case .timedOut: try? await Task.sleep(for: .milliseconds(20))
            }
        }
        return frames
    }

    static func result(_ frames: [ControlResponse]) -> ControlActionResult? {
        frames.compactMap { if case .actionResult(let r) = $0 { r } else { nil } }.last
    }

    static func states(_ frames: [ControlResponse]) -> [String] {
        frames.compactMap {
            switch $0 {
            case .actionBegin(let s), .stateEvent(let s): s.state
            default: nil
            }
        }
    }

    /// Starts `zeovpn connect` through the model and waits for the engine
    /// session of the attempt it started.
    static func startConnect(_ h: M8UIHarness, _ profile: VPNProfile) async throws -> (ControlAnswer, M8EngineSession) {
        let answer = h.model.controlAnswer(ControlRequest(operation: .connect, profile: profile.displayName))
        #expect(await eventually { h.model.runtimeStates[profile.id]?.attemptID != nil })
        let attempt = try #require(h.model.runtimeStates[profile.id]?.attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        return (answer, try #require(h.engine.session(attempt)))
    }

    static func bringUp(_ session: M8EngineSession) throws {
        session.emit(.authenticated)
        session.emit(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!))
        session.emit(.metadataReceived(try ConnectionDetailsUITests.metadata()))
    }

    @Test("connect starts the attempt through the menu's path and ends reached once connected")
    func connectReachesConnected() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        try Self.bringUp(session)
        let frames = await Self.drain(answer)
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .reached)
        #expect(result.state.state == "connected")
        #expect(result.state.stateText == "Connected")
        #expect(Self.states(frames).first == "disconnected")
        #expect(Self.states(frames).contains("connecting"))
        #expect(h.model.controlActions.isEmpty)
        await h.model.disconnect(a.id)
    }

    @Test("connect is refused with the menu's own reason when Connect is not offered")
    func connectRefusedWhenNotOffered() async throws {
        let vpn = try UIFixtures.profile("Profile B", backend: .openVPN)
        let h = try await M8UIHarness.make(profiles: [vpn])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let frames = await Self.drain(h.model.controlAnswer(ControlRequest(operation: .connect, profile: "Profile B")))
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .refused)
        #expect(result.message == UIText.backend(.openVPN))
        #expect(h.model.runtimeStates[vpn.id] ?? .disconnected == .disconnected)
        #expect(h.model.controlActions.isEmpty)
    }

    @Test("two concurrent connects: one owns the attempt, the other is refused and claims nothing")
    func concurrentConnects() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let first = h.model.controlAnswer(ControlRequest(operation: .connect, profile: a.id.rawValue))
        let second = h.model.controlAnswer(ControlRequest(operation: .connect, profile: a.id.rawValue))
        #expect(await eventually { h.model.runtimeStates[a.id]?.attemptID != nil })
        let attempt = try #require(h.model.runtimeStates[a.id]?.attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        // Each runs in a task of its own, so either can come first.
        var frames: [[ControlResponse]] = [[], []]
        func outcomes(atLeast count: Int) async -> [ControlActionOutcome] {
            let limit = Date(timeIntervalSinceNow: 60)
            while frames.compactMap({ Self.result($0) }).count < count, Date() < limit {
                for (index, answer) in [first, second].enumerated() where Self.result(frames[index]) == nil {
                    frames[index] += await Self.drain(answer, timeout: 0.1)
                }
            }
            return frames.compactMap { Self.result($0)?.outcome }
        }
        #expect(await outcomes(atLeast: 1) == [.refused])
        try Self.bringUp(try #require(h.engine.session(attempt)))
        let both = await outcomes(atLeast: 2)
        #expect(both == [.refused, .reached] || both == [.reached, .refused])
        await h.model.disconnect(a.id)
    }

    @Test("a failed attempt ends failed with its cause token; a cancel from the menu is also failed")
    func connectFailedAndCancelled() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        session.emit(.failed(.gatewayUnreachable))
        let result = try #require(Self.result(await Self.drain(answer)))
        #expect(result.outcome == .failed)
        #expect(result.state.failureCause == "gatewayUnreachable")

        let (again, _) = try await Self.startConnect(h, a)
        await h.model.disconnect(a.id)  // the menu's Cancel
        let cancelled = try #require(Self.result(await Self.drain(again)))
        #expect(cancelled.outcome == .failed)
        #expect(cancelled.state.failureCause == "userCancelled")
    }

    @Test("a gateway challenge is reported as input needed, keyed per prompt, and the attempt keeps waiting")
    func challengeNeedsInput() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        session.emit(.authenticationChallenge(try GatewayChallengeUITests.form(promptID: 1)))
        session.emit(.authenticationChallenge(try GatewayChallengeUITests.form(promptID: 2)))
        #expect(await eventually {
            if case .waitingForAuthentication(_, .engineChallenge(let form)) = h.model.runtimeStates[a.id] {
                return form.promptID.rawValue == 2
            }
            return false
        })
        try Self.bringUp(session)
        let frames = await Self.drain(answer)
        let requests = frames.compactMap { frame -> String? in
            if case .stateEvent(let s) = frame { return s.inputRequest }
            return nil
        }
        #expect(requests == ["challenge-1", "challenge-2"])
        #expect(Self.result(frames)?.outcome == .reached)
        await h.model.disconnect(a.id)
    }

    @Test("disconnect of a connected profile ends reached when it is disconnected")
    func disconnectReached() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (connecting, session) = try await Self.startConnect(h, a)
        try Self.bringUp(session)
        #expect(Self.result(await Self.drain(connecting))?.outcome == .reached)

        let frames = await Self.drain(h.model.controlAnswer(ControlRequest(operation: .disconnect, profile: "Profile A")))
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .reached)
        #expect(result.state.state == "disconnected")
        #expect(Self.states(frames).first == "connected")
        #expect(h.model.controlActions.isEmpty)
    }

    @Test("disconnect answers at once from a final state and starts nothing")
    func disconnectFromFinalStates() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let idle = h.model.controlAnswer(ControlRequest(operation: .disconnect, profile: "Profile A"))
        #expect(Self.result(await Self.drain(idle))?.outcome == .reached)

        let (answer, session) = try await Self.startConnect(h, a)
        session.emit(.failed(.engineCrashed))
        _ = await Self.drain(answer)
        let failed = h.model.controlAnswer(ControlRequest(operation: .disconnect, profile: "Profile A"))
        let result = try #require(Self.result(await Self.drain(failed)))
        #expect(result.outcome == .failed)
        #expect(result.state.failureCause == "engineCrashed")
        #expect(h.model.controlActions.isEmpty)
    }

    @Test("the runtime refuses a disconnect naming another attempt and leaves the current one running")
    func staleDisconnectIsRefused() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (_, session) = try await Self.startConnect(h, a)
        try Self.bringUp(session)
        let current = try #require(h.model.runtimeStates[a.id]?.attemptID)
        await #expect(throws: RuntimeError.staleAttempt) {
            try await h.model.coordinator.disconnect(profileID: a.id, expectedAttempt: AttemptID())
        }
        #expect(await h.model.coordinator.state(of: a.id).attemptID == current)
        try await h.model.coordinator.disconnect(profileID: a.id, expectedAttempt: current)
        #expect(await h.wait(a.id, for: .disconnected))
    }

    @Test("an action whose profile is deleted in the app ends deleted")
    func deletedWhileWaiting() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        session.emit(.authenticationChallenge(try GatewayChallengeUITests.form(promptID: 1)))
        #expect(await eventually {
            if case .waitingForAuthentication = h.model.runtimeStates[a.id] { return true }
            return false
        })
        await h.model.deleteProfile(a.id)
        let result = try #require(Self.result(await Self.drain(answer)))
        #expect(result.outcome == .deleted, "\(result)")
        #expect(h.model.controlActions.isEmpty)
    }

    @Test("quit ends a waiting action without a result, so the tool reports that the app stopped first")
    func quitEndsActionsWithoutResult() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, _) = try await Self.startConnect(h, a)
        h.model.finishControlFollows()
        let frames = await Self.drain(answer)
        #expect(Self.result(frames) == nil)
        #expect(h.model.controlActions.isEmpty)
        await h.model.disconnect(a.id)
    }

    @Test("connect through the real socket and client: progress then the final result")
    func connectOverTheSocket() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        // The app's own handler and model behind a server with generous answer
        // limits: under TSan a parallel main-actor suite can hold the actor past
        // the standard 5 s (the quit test does on purpose), and the answer needs it.
        var limits = ControlServer.Limits.standard
        limits.requestTimeoutSeconds = 60
        let server = ControlServer(
            listener: try ControlListener(location: location), handler: AppControlHandler(model: h.model), limits: limits
        )
        try server.start()
        defer { _ = server.stop(timeout: 1, waitingFor: .followers) }
        let seen = LockedValue<[String]>([])
        let call = offPoolTask { () throws -> ControlActionResult in
            try ControlSocketClient(location: location, answerTimeoutSeconds: 60).action(.connect, profile: "Profile A") { state in
                seen.mutate { $0.append(state.state) }
            }
        }
        #expect(await eventually { h.model.runtimeStates[a.id]?.attemptID != nil })
        let attempt = try #require(h.model.runtimeStates[a.id]?.attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        try Self.bringUp(try #require(h.engine.session(attempt)))
        let result = try await call.value
        #expect(result.outcome == .reached)
        #expect(seen.get().first == "disconnected")
        #expect(seen.get().contains("connecting"))
        await h.model.disconnect(a.id)
    }

    // MARK: Review round 1

    @Test("a challenge relayed while the engine's start is still suspended reaches the tool as input needed before the user answers")
    func inputNoticeWhileStartIsSuspended() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let released = LockedValue(false)
        let form = try GatewayChallengeUITests.form(promptID: 1)
        h.engine.onStart { session in
            session.emit(.authenticationChallenge(form))
            while !released.get() { try? await Task.sleep(for: .milliseconds(10)) }
        }
        let answer = h.model.controlAnswer(ControlRequest(operation: .connect, profile: "Profile A"))
        let early = await Self.drain(answer, until: { frame in
            if case .stateEvent(let s) = frame { return s.inputRequest != nil }
            return false
        })
        #expect(early.contains { if case .stateEvent(let s) = $0 { s.inputRequest == "challenge-1" } else { false } })
        #expect(!released.get(), "the notice arrived only after start returned")
        released.set(true)
        let attempt = try #require(h.model.runtimeStates[a.id]?.attemptID)
        try Self.bringUp(try #require(h.engine.session(attempt)))
        #expect(Self.result(await Self.drain(answer))?.outcome == .reached)
        await h.model.disconnect(a.id)
    }

    @Test("a disconnect for an earlier attempt cannot join a replacement attempt's teardown; one for that attempt can")
    func staleDisconnectDuringReplacementTeardown() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (first, firstSession) = try await Self.startConnect(h, a)
        try Self.bringUp(firstSession)
        _ = await Self.drain(first)
        let attemptA = try #require(h.model.runtimeStates[a.id]?.attemptID)
        await h.model.disconnect(a.id)
        #expect(await h.wait(a.id, for: .disconnected))

        // Hold B's teardown open (the hook applies to sessions made after it).
        let released = LockedValue(false)
        h.engine.onStop { while !released.get() { try? await Task.sleep(for: .milliseconds(10)) } }
        let (second, secondSession) = try await Self.startConnect(h, a)
        try Self.bringUp(secondSession)
        _ = await Self.drain(second)
        let attemptB = try #require(h.model.runtimeStates[a.id]?.attemptID)
        let teardown = Task { await h.model.disconnect(a.id) }
        #expect(await eventually { h.model.runtimeStates[a.id] == .disconnecting(attemptB) })
        await #expect(throws: RuntimeError.staleAttempt) {
            try await h.model.coordinator.disconnect(profileID: a.id, expectedAttempt: attemptA)
        }
        released.set(true)
        await teardown.value
        #expect(await h.wait(a.id, for: .disconnected))
    }

    @Test("a final state seen while the profile's deletion is pending is held, then delivered when the profile stays")
    func deletionHoldReleasesWhenProfileStays() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        h.model.beginControlDeletion(a.id)
        session.emit(.failed(.gatewayUnreachable))
        #expect(await h.wait(a.id, for: .failed(.gatewayUnreachable)))
        let held = await Self.drain(answer, timeout: 0.5)
        #expect(Self.result(held) == nil, "the result went out while the deletion was pending")
        h.model.endControlDeletion(a.id)
        let result = try #require(Self.result(await Self.drain(answer)))
        #expect(result.outcome == .failed)
        #expect(result.state.failureCause == "gatewayUnreachable")
    }

    @Test("the first final state during a deletion hold is latched: a later end of the tunnel does not turn a reached connect into a failure")
    func deletionHoldLatchesFirstFinal() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        h.model.beginControlDeletion(a.id)
        try Self.bringUp(session)
        #expect(await eventually { if case .connected = h.model.runtimeStates[a.id] { true } else { false } })
        session.emit(.failed(.gatewayUnreachable))
        #expect(await h.wait(a.id, for: .failed(.gatewayUnreachable)))
        #expect(Self.result(await Self.drain(answer, timeout: 0.5)) == nil)
        h.model.endControlDeletion(a.id)
        let result = try #require(Self.result(await Self.drain(answer)))
        #expect(result.outcome == .reached, "\(result)")
        #expect(result.state.state == "connected")
    }

    @Test("overlapping deletions: the hold lasts until the last call returns, which can still end the action deleted")
    func overlappingDeletionsHoldUntilLast() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (answer, session) = try await Self.startConnect(h, a)
        h.model.beginControlDeletion(a.id)
        h.model.beginControlDeletion(a.id)
        session.emit(.failed(.gatewayUnreachable))
        #expect(await h.wait(a.id, for: .failed(.gatewayUnreachable)))
        // The first call returns with the profile still listed.
        h.model.endControlDeletion(a.id)
        #expect(Self.result(await Self.drain(answer, timeout: 0.5)) == nil, "released while another deletion was pending")
        // The second removes it.
        h.model.profiles = []
        h.model.endControlDeletion(a.id)
        #expect(Self.result(await Self.drain(answer))?.outcome == .deleted)
        #expect(h.model.controlDeletions.isEmpty)
    }

    @Test("a watch registered after deletion began holds too, so the order of delete and request does not matter")
    func deletionHoldCoversLateWatches() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (first, session) = try await Self.startConnect(h, a)
        try Self.bringUp(session)
        _ = await Self.drain(first)
        h.model.beginControlDeletion(a.id)
        let answer = h.model.controlAnswer(ControlRequest(operation: .disconnect, profile: "Profile A"))
        #expect(await h.wait(a.id, for: .disconnected))
        #expect(Self.result(await Self.drain(answer, timeout: 0.5)) == nil)
        h.model.profiles = []
        h.model.endControlDeletion(a.id)
        #expect(Self.result(await Self.drain(answer))?.outcome == .deleted)
    }

    @Test("the begin frame never asks for input, and a disconnect never reports an input request")
    func noInputNoticeOutsideOwnedConnect() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let (connecting, session) = try await Self.startConnect(h, a)
        session.emit(.authenticationChallenge(try GatewayChallengeUITests.form(promptID: 1)))
        #expect(await eventually {
            if case .waitingForAuthentication = h.model.runtimeStates[a.id] { return true }
            return false
        })
        let refused = await Self.drain(h.model.controlAnswer(ControlRequest(operation: .connect, profile: "Profile A")))
        #expect(Self.result(refused)?.outcome == .refused)
        let disconnect = await Self.drain(h.model.controlAnswer(ControlRequest(operation: .disconnect, profile: "Profile A")))
        for frames in [refused, disconnect] {
            for frame in frames {
                switch frame {
                case .actionBegin(let s), .stateEvent(let s): #expect(s.inputRequest == nil, "\(s)")
                case .actionResult(let r): #expect(r.state.inputRequest == nil)
                default: break
                }
            }
        }
        #expect(Self.result(disconnect)?.outcome == .failed)
        _ = await Self.drain(connecting)
    }

    @Test("a cleanup-pending result carries the same cleanup summary status reports")
    func cleanupPendingCarriesSummary() async throws {
        let a = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let summary = CleanupSummary(scope: .leaseRelease, retryable: true, failures: [.helper(.unavailable)])
        h.model.runtimeStates[a.id] = .cleanupPending(summary)
        let result = try #require(Self.result(await Self.drain(
            h.model.controlAnswer(ControlRequest(operation: .disconnect, profile: "Profile A"))
        )))
        #expect(result.outcome == .cleanupPending)
        #expect(result.cleanup == AppModel.controlCleanup(summary))
        #expect(result.cleanup?.failures == [UIText.cleanupFailure(.helper(.unavailable))])
        #expect(result.cleanup == h.model.controlStatus(of: a).cleanup)
    }
}
