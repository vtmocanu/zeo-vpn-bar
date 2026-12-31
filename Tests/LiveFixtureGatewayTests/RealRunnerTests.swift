import Darwin
import EngineRunnerProtocol
import Foundation
import LiveFixtureGateway
@testable import OpenConnectRunnerCore
import Testing
import VPNCore

func secret(_ text: String) throws -> SecretBytes {
    var builder = try SecretBytesBuilder(capacity: text.utf8.count)
    for byte in text.utf8 { try builder.append(byte) }
    return builder.finish()
}

/// The real auth runner on its own thread, over a socket pair.
final class AuthRun: @unchecked Sendable {
    let app: Int32
    let runner: Int32
    private let done = DispatchSemaphore(value: 0)

    init() throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        app = pair[0]
        runner = pair[1]
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        for descriptor in pair {
            try #require(setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
        }
        Thread { [runner, done] in
            _ = OpenConnectRunnerMain.runAuth(on: runner)
            _ = shutdown(runner, SHUT_WR)
            done.signal()
        }.start()
    }

    func start(port: UInt16, pin: String, password: String) throws {
        let request = AuthRunnerRequest.authStart(try AuthStartRequest(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
            username: VPNUsername(rawValue: "fixture-user"),
            endpoints: [VPNEndpoint(host: loopbackHost(), port: Int(port))],
            serverPins: [#require(ServerPin(rawValue: pin))], clientCertificatePath: nil,
            loginPassword: secret(password), certificatePassphrase: nil))
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(request), to: app, stream: .appToAuth)
    }

    /// The terminal event: the cookie on success, or the failure code.
    enum Outcome { case cookie([UInt8]), failed(AuthFailureCode) }

    func outcome() throws -> Outcome {
        var budget = RunnerStreamBudget()
        while true {
            let frame = try RunnerFrameIO.readFrame(from: app, stream: .authToApp, budget: &budget)
            var decoded: AuthRunnerEvent?
            try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
            let event = decoded.take()!
            switch consume event {
            case .diagnostic: continue
            case .form: Issue.record("the fixture's login crossed the socket as a prompt"); return .failed(.unsupportedForm)
            case .succeeded(let success): return .cookie(success.withCookieBytes { Array($0) })
            case .failed(let code): return .failed(code)
            case .serverKey: throw RunnerProtocolError.invalidBody
            }
        }
    }

    /// The next prompt or terminal event, for a login that asks a challenge.
    enum Step { case form(GatewayAuthForm), cookie([UInt8]), failed(AuthFailureCode) }

    func step() throws -> Step {
        var budget = RunnerStreamBudget()
        while true {
            let frame = try RunnerFrameIO.readFrame(from: app, stream: .authToApp, budget: &budget)
            var decoded: AuthRunnerEvent?
            try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
            let event = decoded.take()!
            switch consume event {
            case .diagnostic: continue
            case .form(let form): return .form(form)
            case .succeeded(let success): return .cookie(success.withCookieBytes { Array($0) })
            case .failed(let code): return .failed(code)
            case .serverKey: throw RunnerProtocolError.invalidBody
            }
        }
    }

    func answer(_ form: GatewayAuthForm, field: String, with text: String) throws {
        var response = ChallengeResponse(promptID: form.promptID)
        try response.setText(secret(text), for: #require(GatewayAuthFieldName(rawValue: field)))
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(response)), to: app,
                                     stream: .appToAuth)
    }

    func finish() throws { try #require(done.wait(timeout: .now() + 30) == .success) }
    deinit { close(app); close(runner) }
}

/// The real tunnel runner on its own thread.
private final class TunnelRun: @unchecked Sendable {
    let helper: Int32
    let runner: Int32
    let tunnel: Int32
    let packets: Int32
    private let done = DispatchSemaphore(value: 0)

    init() throws {
        var commands: [Int32] = [-1, -1]
        var traffic: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &commands) == 0)
        try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &traffic) == 0)
        helper = commands[0]; runner = commands[1]
        tunnel = traffic[0]; packets = traffic[1]
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        try #require(setsockopt(helper, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
        Thread { [runner, tunnel, done] in
            _ = OpenConnectRunnerMain.runTunnel(on: runner, tunnelDescriptor: tunnel, identityDescriptor: -1,
                                                routeProbe: { _ in false })
            _ = shutdown(runner, SHUT_WR)
            done.signal()
        }.start()
    }

    func start(port: UInt16, pin: String, cookie: [UInt8]) throws {
        var builder = try SecretBytesBuilder(capacity: cookie.count)
        for byte in cookie { try builder.append(byte) }
        let host = loopbackHost()
        let command = try TunnelStartCommand(
            engineProtocol: .anyConnect, connectURL: #require(EngineConnectURL(rawValue: "https://\(host):\(port)/")),
            gatewayAddress: #require(IPAddressLiteral(rawValue: host)), serverPin: #require(ServerPin(rawValue: pin)),
            cookie: builder.finish(), certificatePassphrase: nil)
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(TunnelRunnerCommand.tunnelStart(command)), to: helper,
                                     stream: .helperToTunnel)
    }

    func event() throws -> TunnelRunnerEvent {
        var budget = RunnerStreamBudget()
        while true {
            let frame = try RunnerFrameIO.readFrame(from: helper, stream: .tunnelToHelper, budget: &budget)
            let event = try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) }
            if case .diagnostic = event { continue }
            return event
        }
    }

    func stop() throws {
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(TunnelRunnerCommand.stop), to: helper, stream: .helperToTunnel)
    }

    func finish() throws { try #require(done.wait(timeout: .now() + 30) == .success) }
    deinit { close(helper); close(runner); close(tunnel); close(packets) }
}

@Suite("Live fixture: the real runner against slot A", .serialized, .offCooperativePool, .timeLimit(.minutes(2)))
struct LiveFixtureRealRunnerTests {
    @Test func theRealRunnersLogInAndHoldTheSplitTunnel() throws {
        let harness = try LiveHarness(limits: patientLimits())
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password")
        let cookie: [UInt8]
        switch try auth.outcome() {
        case .cookie(let value): cookie = value
        case .failed(let code): Issue.record("auth failed with \(code)"); return
        }
        try auth.finish()
        #expect(cookie.count == 32)

        let tunnel = try TunnelRun()
        try tunnel.start(port: harness.port, pin: harness.server.pin, cookie: cookie)
        #expect(try tunnel.event() == .tlsConnected)
        guard case .up(let metadata) = try tunnel.event() else { Issue.record("expected up metadata"); return }
        #expect(metadata.ipv4?.address.rawValue == "192.0.2.10")
        #expect(metadata.ipv4SplitInclude.map(\.rawValue) == ["192.0.2.0/24"])
        #expect(metadata.dnsServers.isEmpty)
        #expect(metadata.gatewayAddress.rawValue == loopbackHost())
        try tunnel.stop()
        #expect(try tunnel.event() == .exited(.engineExited))
        try tunnel.finish()
        // The tunnel-closed event follows the client's disconnect.
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while harness.log.events.count < 3 && ContinuousClock.now < deadline { usleep(20_000) }
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted, .tunnelOpen, .tunnelClosed])
    }

    @Test func theRealRunnerReportsAWrongPasswordAsRejected() throws {
        let harness = try LiveHarness(limits: patientLimits())
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "wrong-password")
        switch try auth.outcome() {
        case .cookie: Issue.record("a wrong password was accepted")
        case .failed(let code): #expect(code == .authenticationRejected)
        }
        try auth.finish()
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginRefused])
    }
}

@Suite("Live fixture: the real runner against slot B", .serialized, .offCooperativePool, .timeLimit(.minutes(2)))
struct LiveFixtureSlotBRealRunnerTests {
    @Test func theSavedPasswordIsUsedAndTheChallengeIsAlwaysAPrompt() throws {
        let harness = try LiveHarness(slot: .slotB, limits: patientLimits())
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password")
        let first = try auth.step()
        guard case .form(let form) = first else { Issue.record("expected the challenge prompt, got \(first)"); return }
        #expect(form.isSecondFactor)
        #expect(form.fields.map(\.name.rawValue) == ["code"])
        try auth.answer(form, field: "code", with: "fixture-code")
        let second = try auth.step()
        guard case .cookie(let cookie) = second else {
            Issue.record("expected a session, got \(second), events \(harness.log.events)")
            return
        }
        try auth.finish()

        let tunnel = try TunnelRun()
        try tunnel.start(port: harness.port, pin: harness.server.pin, cookie: cookie)
        #expect(try tunnel.event() == .tlsConnected)
        guard case .up(let metadata) = try tunnel.event() else { Issue.record("expected up metadata"); return }
        #expect(metadata.ipv4?.address.rawValue == "198.51.100.10")
        #expect(metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
        #expect(metadata.dnsServers.isEmpty)
        try tunnel.stop()
        #expect(try tunnel.event() == .exited(.engineExited))
        try tunnel.finish()
        #expect(harness.stop() == .requested)
    }

    @Test func aWrongAnswerIsRejected() throws {
        let harness = try LiveHarness(slot: .slotB, limits: patientLimits())
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password")
        guard case .form(let form) = try auth.step() else { Issue.record("expected the challenge prompt"); return }
        try auth.answer(form, field: "code", with: "wrong-code")
        switch try auth.step() {
        case .cookie: Issue.record("a wrong answer was accepted")
        case .failed(let code): #expect(code == .authenticationRejected)
        case .form: Issue.record("the failure form crossed the socket as a prompt")
        }
        try auth.finish()
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginRefused])
    }
}
