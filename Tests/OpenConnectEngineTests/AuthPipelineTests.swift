import EngineRunnerProtocol
import Darwin
import Foundation
import PrivilegedIPC
import RunnerTrust
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine
@testable import VPNCore

@Suite("OpenConnect adapter: auth outcomes, caps and challenge delivery", .serialized, .timeLimit(.minutes(1)))
struct AuthPipelineTests {
    private actor FirstWriteGate {
        var arrived = false
        private var released = false
        private var continuation: CheckedContinuation<Void, Never>?
        func wait() async {
            arrived = true
            guard !released else { return }
            await withCheckedContinuation { continuation = $0 }
        }
        func open() { released = true; continuation?.resume(); continuation = nil }
    }
    private final class AdvancingBudgetClock: @unchecked Sendable {
        private let lock = NSLock()
        private var instant = ContinuousClock.now
        func next() -> ContinuousClock.Instant {
            lock.withLock { instant = instant.advanced(by: .milliseconds(100)); return instant }
        }
    }

    @Test func aFrameHandoffTransfersOneAllocationExactlyOnce() {
        let bytes = SecretBytes(copying: Array("handoff-secret-sentinel".utf8))
        let identity = bytes.storageIdentity
        let handoff = AuthFrameHandoff(bytes)
        guard let frame = handoff.take() else { Issue.record("lost frame"); return }
        #expect(frame.storageIdentity == identity)
        #expect(frame.withUnsafeBytes { $0.elementsEqual("handoff-secret-sentinel".utf8) })
        let second = handoff.take()
        switch consume second {
        case .some: Issue.record("frame was handed off twice")
        case .none: break
        }
    }

    @Test(arguments: [
        (AuthFailureCode.authenticationRejected, EngineEventKind.authenticationRejected),
        (.certificatePassphrase, .failed(.certificatePassphrase)),
        (.pinMismatch, .failed(.pinMismatch)), (.samlRequired, .failed(.samlRequired)),
        (.unsupportedForm, .failed(.unsupportedForm)), (.gatewayUnreachable, .failed(.gatewayUnreachable)),
        (.gatewayRouteUnusable, .failed(.gatewayRouteUnusable)), (.engineExited, .failed(.engineExited)),
        (.cancelled, .failed(.engineCrashed)),
    ])
    func everyAuthCodeTravelsThroughARealChild(_ code: AuthFailureCode, _ expected: EngineEventKind) async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "failure-" + code.rawValue)
        await world.start()
        #expect(await eventually { world.recorder.kinds == [expected] })
        #expect(await world.service.starts == 0)
        try await world.close()
    }

    @Test(arguments: [
        ("malformed", EngineFailureReason.engineCrashed), ("exit-empty", .engineCrashed),
        ("duplicate-prompt", .engineCrashed), ("flood", .engineCrashed),
        ("frame-cap", .engineCrashed), ("form-cap", .unsupportedForm),
        ("wrong-host", .invalidAuthResult), ("bad-cookie", .invalidAuthResult),
        ("wrong-pin", .invalidAuthResult), ("oversized-prefix", .engineCrashed),
        ("unanswered-success", .engineCrashed),
    ])
    func refusedStreamsEndWithoutStartingATunnel(_ scenario: String, _ expected: EngineFailureReason) async throws {
        let fixture = try DriverFixture.shared.get()
        let fixed = ContinuousClock.now
        let ticking = AdvancingBudgetClock()
        let clock: @Sendable () -> ContinuousClock.Instant
        if scenario == "frame-cap" { clock = { ticking.next() } }
        else { clock = { fixed } }
        let launcher = AuthRunnerLauncher(executable: fixture.scriptURL, verifier: RunnerVerifier(identity: fixture.identity), streamClock: clock)
        let world = try await SessionWorld.make(launcher: launcher, group: scenario)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(expected)) })
        #expect(await world.service.starts == 0)
        if scenario == "bad-cookie" {
            #expect(await world.session.diagnosticSnapshot == [EngineDiagnosticLine(rawValue: "auth result rejected: invalidCookie")!])
        }
        try await world.close()
    }

    @Test func aCurrentChallengeAcceptsOnlyOneAnswerAndItsCookieReachesTheHelper() async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "challenge")
        let start = Task { await world.start() }
        #expect(await eventually { world.recorder.kinds.contains { if case .authenticationChallenge = $0 { true } else { false } } })
        let challenge = try #require(world.recorder.kinds.compactMap { if case .authenticationChallenge(let form) = $0 { form } else { nil } }.first)
        var wrong = ChallengeResponse(promptID: ChallengePromptID(rawValue: 2)!)
        try wrong.setText(SecretBytes(copying: Array("wrong-answer-sentinel".utf8)), for: challenge.fields[0].name)
        #expect(await world.session.submitChallengeResponse(wrong) == .stalePrompt)
        var answer = ChallengeResponse(promptID: challenge.promptID)
        try answer.setText(SecretBytes(copying: Array("fixture-code".utf8)), for: challenge.fields[0].name)
        #expect(await world.session.submitChallengeResponse(answer) == .accepted)
        #expect(await world.session.submitChallengeResponse(ChallengeResponse(promptID: challenge.promptID)) == .stalePrompt)
        await start.value
        #expect(await world.service.starts == 1)
        #expect(await world.service.cookieMatches)
        try await world.close()
    }

    @Test func requestedCancellationHasNoFailureEventAndUnblocksStart() async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "challenge")
        let start = Task { await world.start() }
        #expect(await eventually { !world.recorder.kinds.isEmpty })
        let form = try #require(world.recorder.kinds.compactMap { if case .authenticationChallenge(let form) = $0 { form } else { nil } }.first)
        await world.session.cancelChallenge(promptID: form.promptID)
        await start.value
        #expect(!world.recorder.kinds.contains { if case .failed = $0 { true } else { false } })
        #expect(await world.service.starts == 0)
        #expect(OpenConnectSession.authFailure(.cancelled, cancellationRequested: true) == nil)
        try await world.close()
    }

    @Test func aTerminalFrameDoesNotLetAMaliciousChildSurvive() async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "terminal-hang")
        let begin = ContinuousClock.now
        await world.start()
        #expect(await world.session.authTerminationStatus == SIGKILL)
        let delay = try #require(await world.session.authKillDelay)
        #expect(delay >= AuthRunnerConnection.cancellationGrace)
        #expect(begin.duration(to: .now) < .seconds(30))
        #expect(await world.service.starts == 1)
        try await world.close()
    }

    @Test func cancelDuringAPartialFrameUnblocksTheDedicatedReader() async throws {
        let fixture = try DriverFixture.shared.get()
        let marker = fixture.directory.appendingPathComponent("partial-frame-sent")
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "partial-frame")
        let start = Task { await world.start() }
        #expect(await eventually { FileManager.default.fileExists(atPath: marker.path) })
        let begin = ContinuousClock.now
        await world.session.stop()
        await start.value
        #expect(begin.duration(to: .now) < .seconds(30))
        #expect(await world.session.authTerminationStatus == SIGKILL)
        let delay = try #require(await world.session.authKillDelay)
        #expect(delay >= AuthRunnerConnection.cancellationGrace)
        #expect(await world.service.starts == 0)
        #expect(world.recorder.kinds.isEmpty)
        try await world.close()
    }

    @Test func stopWhileAuthStartWriteReturnsPreservesTheFullGrace() async throws {
        let fixture = try DriverFixture.shared.get()
        let gate = FirstWriteGate()
        let launcher = AuthRunnerLauncher(executable: fixture.scriptURL, verifier: RunnerVerifier(identity: fixture.identity),
            afterInitialWrite: { await gate.wait() })
        let world = try await SessionWorld.make(launcher: launcher, group: "never-answer")
        let start = Task { await world.start() }
        defer { Task { await gate.open(); await world.session.stop() } }
        try #require(await eventually { await gate.arrived })
        let stop = Task { await world.session.stop() }
        try #require(await eventually { await world.session.cancellationRequested })
        await gate.open()
        await start.value
        await stop.value
        #expect(await world.session.authTerminationStatus == SIGKILL)
        let delay = try #require(await world.session.authKillDelay)
        #expect(delay >= AuthRunnerConnection.cancellationGrace)
        #expect(delay < .seconds(30))
        #expect(await world.service.starts == 0)
        try await world.close()
    }

    @Test func diagnosticFloodIsDroppedAndTheRingIsBounded() async throws {
        let fixture = try DriverFixture.shared.get()
        let fixed = ContinuousClock.now
        let launcher = AuthRunnerLauncher(executable: fixture.scriptURL, verifier: RunnerVerifier(identity: fixture.identity),
            streamClock: { fixed })
        let world = try await SessionWorld.make(launcher: launcher, group: "diagnostic-burst")
        await world.start()
        #expect(await world.session.diagnosticSnapshot.map(\.rawValue) == (1...16).map { "fixture diagnostic \($0)" })
        #expect(await world.service.starts == 1)
        try await world.close()
    }

    @Test(arguments: [
        (EngineRequestError.invalidCookie, "invalidCookie"),
        (.invalidCertificatePassphrase, "invalidCertificatePassphrase"),
        (.invalidPKCS12, "invalidPKCS12"), (.clientIdentityNotAllowed, "clientIdentityNotAllowed"),
        (.invalidExcludedRoutes, "invalidExcludedRoutes"),
        (.invalidIncludedRoutes, "invalidIncludedRoutes"),
        (.invalidExtraDomains, "invalidExtraDomains"),
        (.invalidDNSServers, "invalidDNSServers"),
    ])
    func fixedDiagnosticConstantsAreCheckedAndContainNoResultValue(_ error: EngineRequestError, _ name: String) throws {
        let line = try #require(OpenConnectSession.rejectionDiagnostic(error))
        #expect(line.rawValue == "auth result rejected: " + name)
    }
}
