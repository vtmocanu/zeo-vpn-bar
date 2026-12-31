import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
@testable import OpenConnectRunnerCore
import TestFolders
import Testing
import VPNCore
import COpenConnect

private let loginXML = """
<?xml version="1.0"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
  <auth id="main"><form method="post" action="/">
    <input type="text" name="username" label="User"/>
    <input type="password" name="password" label="Password"/>
  </form></auth>
</config-auth>
"""

private let successXML = """
<?xml version="1.0"?>
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
  <session-token>fixture-cookie</session-token><auth id="success"/>
</config-auth>
"""

/// One dedicated owner thread runs all the server's blocking operations.
private struct GatewayStep: Sendable {
    let xml: String
    var expected: [String] = []
    var status = 200
    var forbidden: [String] = []
    /// Answers with a redirect to this address, without a body.
    var location: String?
}

private final class FixtureIOResult: @unchecked Sendable {
    private let lock = NSLock()
    private var error: (any Error)?

    func record(_ error: any Error) { lock.lock(); self.error = error; lock.unlock() }
    func check() throws {
        lock.lock()
        let result = error
        lock.unlock()
        if let result { throw result }
    }
}

private final class FixtureTrace: @unchecked Sendable {
    private let lock = NSLock()
    private let started = ContinuousClock.now
    private var events: [String] = []
    func record(_ label: String) {
        lock.lock()
        if events.count == 64 { events.removeFirst() }
        let duration = started.duration(to: .now).components
        let milliseconds = duration.seconds * 1_000 + duration.attoseconds / 1_000_000_000_000_000
        events.append("\(milliseconds)ms \(label)")
        lock.unlock()
    }
    func snapshot() -> String {
        lock.lock()
        defer { lock.unlock() }
        return events.joined(separator: ", ")
    }
}

private final class GatewayFixture: @unchecked Sendable {
    let pointer: OpaquePointer
    let host: String
    let port: UInt16
    let pin: ServerPin
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var outcome: Int32?
    private let requestArrived = DispatchSemaphore(value: 0)
    private let releaseResponse = DispatchSemaphore(value: 0)

    /// `canStopListening` reserves the port, so nothing else can answer on it
    /// after the gateway stops listening.
    init(rsa: Bool = false, canStopListening: Bool = false) throws {
        var error: Int32 = 0
        let created = canStopListening ? fake_gateway_new_with_refusal_lease(&error)
            : rsa ? fake_gateway_new_rsa(&error) : fake_gateway_new(&error)
        pointer = try #require(created, "gateway creation failed with code \(error)")
        host = String(cString: fake_gateway_host(pointer))
        port = fake_gateway_port(pointer)
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        try #require(fake_gateway_ca_trusted(pointer) == 1)
    }

    func start(rejectPassword: Bool = false, expectRejectedTLS: Bool = false) {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if expectRejectedTLS {
                let rejectedBeforeHTTP = result != 0 && fake_gateway_request_bytes(self.pointer) == 0 && fake_gateway_stage(self.pointer) >= 3
                self.complete(rejectedBeforeHTTP ? 0 : -EINVAL)
                return
            }
            if result == 0 { result = loginXML.withCString { fake_gateway_respond(self.pointer, $0) } }
            if result == 0 { result = fake_gateway_read_request(self.pointer) }
            if result == 0 {
                let username = fake_gateway_request_contains(self.pointer, "fixture-user")
                let password = fake_gateway_request_contains(self.pointer, "fixture-password")
                if username != 1 || password != 1 { result = -EINVAL }
            }
            if result == 0 {
                let response = rejectPassword ? loginXML : successXML
                result = response.withCString { fake_gateway_respond(self.pointer, $0) }
            }
            self.complete(result)
        }.start()
    }

    private func complete(_ result: Int32) {
        lock.lock()
        outcome = result
        lock.unlock()
        done.signal()
    }

    func start(script: [GatewayStep]) {
        Thread {
            var result: Int32 = 0
            for step in script {
                result = fake_gateway_read_request(self.pointer)
                if result != 0 { break }
                for expected in step.expected {
                    if expected.withCString({ fake_gateway_request_contains(self.pointer, $0) }) != 1 {
                        result = -EINVAL
                        break
                    }
                }
                for forbidden in step.forbidden {
                    if forbidden.withCString({ fake_gateway_request_contains(self.pointer, $0) }) == 1 { result = -EINVAL }
                }
                if result != 0 { break }
                if let location = step.location {
                    result = fake_gateway_cstp_response(self.pointer, 302, "Location: \(location)\r\nContent-Length: 0\r\nConnection: close\r\n")
                } else {
                    result = step.xml.withCString { fake_gateway_respond_status(self.pointer, Int32(step.status), $0) }
                }
                if result != 0 { break }
            }
            self.complete(result)
        }.start()
    }

    /// Answers the first request with `form`, then disappears once the
    /// password has arrived: no answer, and no new connection is possible.
    func startLosingTheNetworkAfterThePassword(form: String) {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if result == 0 { result = form.withCString { fake_gateway_respond(self.pointer, $0) } }
            if result == 0 { result = fake_gateway_read_request(self.pointer) }
            if result == 0, fake_gateway_request_contains(self.pointer, "fixture-password") != 1 { result = -EINVAL }
            if result == 0 { result = fake_gateway_stop_listening(self.pointer) }
            fake_gateway_close_connection(self.pointer)
            self.complete(result)
        }.start()
    }

    func startHoldingResponse() {
        Thread {
            let result = fake_gateway_read_request(self.pointer)
            self.requestArrived.signal()
            let released = self.releaseResponse.wait(timeout: .now() + 20) == .success
            fake_gateway_close_connection(self.pointer)
            self.complete(result == 0 && released ? 0 : -EINVAL)
        }.start()
    }

    func startHoldingSecondHandshake() {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if result == 0 { result = challengeXML.withCString { fake_gateway_respond(self.pointer, $0) } }
            if result == 0 { result = fake_gateway_accept_without_tls(self.pointer) }
            self.requestArrived.signal()
            let released = self.releaseResponse.wait(timeout: .now() + 20) == .success
            fake_gateway_close_connection(self.pointer)
            self.complete(result == 0 && released ? 0 : -EINVAL)
        }.start()
    }

    func waitForHeldRequest() throws {
        try #require(requestArrived.wait(timeout: .now() + 15) == .success)
    }

    func releaseHeldRequest() { releaseResponse.signal() }

    func startMonitoring() throws { try #require(fake_gateway_monitor_start(pointer) == 0) }

    func finishMonitoring(expected: UInt32) throws {
        try #require(fake_gateway_monitor_stop(pointer) == 0)
        #expect(fake_gateway_connections(pointer) == expected)
    }

    func finish() throws {
        try #require(done.wait(timeout: .now() + 30) == .success, "gateway thread did not finish")
        lock.lock()
        let result = outcome
        lock.unlock()
        #expect(result == 0)
    }

    deinit { fake_gateway_free(pointer) }
}

private final class RunnerFixture: @unchecked Sendable {
    let app: Int32
    let runner: Int32
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var status: Int32?

    init(receiveSeconds: Int = 15) throws {
        var pair: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        app = pair[0]
        runner = pair[1]
        var timeout = timeval(tv_sec: receiveSeconds, tv_usec: 0)
        for descriptor in pair {
            try #require(setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
            try #require(setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
        }
    }

    func start(
        barrier: DispatchSemaphore? = nil,
        routeProbe: @escaping @Sendable (VPNEndpoint) -> Bool = { RouteProbe.isUnusable($0) },
        socketSetup: @escaping @Sendable (Int32) -> Void = { _ in },
        trace: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        Thread {
            barrier?.wait()
            let result = OpenConnectRunnerMain.runAuth(on: self.runner, routeProbe: routeProbe, socketSetup: socketSetup, trace: trace)
            trace("fixture.runner.return=\(result)")
            self.lock.lock()
            self.status = result
            self.lock.unlock()
            _ = shutdown(self.runner, SHUT_WR)
            self.done.signal()
        }.start()
    }

    func startFormTest(secrets: RunnerSecretHandoff) {
        Thread {
            var result: Int32 = 70
            do {
                let control = try AuthControl(descriptor: self.runner, secrets: secrets)
                control.start(budget: RunnerStreamBudget())
                let context = AuthLibraryContext(secrets: secrets, control: control, socketSetup: { _ in })
                var field = oc_form_opt()
                field.type = OC_FORM_OPT_PASSWORD
                field.name = strdup("passwd")
                field.label = strdup("Challenge")
                var form = oc_auth_form()
                form.auth_id = strdup("_challenge")
                defer {
                    free(form.auth_id); free(field.name); free(field.label)
                    if let value = field._value {
                        memset_s(value, strlen(value), 0, strlen(value))
                        free(value)
                    }
                }
                result = withUnsafeMutablePointer(to: &field) { field in
                    form.opts = field
                    return context.fill(&form)
                }
                control.finish()
            } catch { Issue.record(error) }
            self.lock.lock()
            self.status = result
            self.lock.unlock()
            _ = shutdown(self.runner, SHUT_WR)
            self.done.signal()
        }.start()
    }

    func finish(expected: Int32 = 0) throws {
        try #require(done.wait(timeout: .now() + 30) == .success, "runner thread did not finish")
        lock.lock()
        let result = status
        lock.unlock()
        #expect(result == expected)
        #expect(result.map { !(200...211).contains($0) } == true)
    }

    var hasFinished: Bool {
        lock.lock(); defer { lock.unlock() }
        return status != nil
    }

    deinit { close(app); close(runner) }
}

private func fixturePassword(_ value: String) throws -> SecretBytes {
    var builder = try SecretBytesBuilder(capacity: value.utf8.count)
    try value.utf8.withContiguousStorageIfAvailable { try builder.append(contentsOf: UnsafeRawBufferPointer($0)) }
    return builder.finish()
}

private func sendStart(
    to runner: RunnerFixture, gateway: GatewayFixture,
    password: String = "fixture-password", pin: ServerPin? = nil, endpointHost: String? = nil,
    certificatePath: RunnerFilePath? = nil, certificatePassphrase: String? = nil,
    engineProtocol: OpenConnectProtocol = .anyConnect, gpEntry: GlobalProtectEntry? = nil,
    endpoints: [VPNEndpoint]? = nil, pins: [ServerPin]? = nil, authGroup: OpenConnectAuthGroup? = nil,
    username: String = "fixture-user"
) throws {
    var passphrase: SecretBytes?
    if let certificatePassphrase { passphrase = try fixturePassword(certificatePassphrase) }
    let start = try AuthStartRequest(
        engineProtocol: engineProtocol, gpEntry: gpEntry, authGroup: authGroup,
        username: VPNUsername(rawValue: username),
        endpoints: endpoints ?? [VPNEndpoint(host: endpointHost ?? gateway.host, port: Int(gateway.port))],
        serverPins: pins ?? [pin ?? gateway.pin], clientCertificatePath: certificatePath,
        loginPassword: fixturePassword(password), certificatePassphrase: passphrase.take()
    )
    let request = AuthRunnerRequest.authStart(start)
    let frame = try RunnerFrameCodec.encode(request)
    try RunnerFrameIO.writeFrame(frame, to: runner.app, stream: .appToAuth)
}

private func readEvent(from runner: RunnerFixture, includeDiagnostics: Bool = false) throws -> AuthRunnerEvent {
    var budget = RunnerStreamBudget()
    while true {
        let frame = try RunnerFrameIO.readFrame(from: runner.app, stream: .authToApp, budget: &budget)
        var result: AuthRunnerEvent?
        try frame.withUnsafeBytes { result = try RunnerFrameCodec.decodeAuthEvent($0) }
        let event = result.take()!
        switch consume event {
        case .diagnostic(let line):
            #expect(line.rawValue.utf8.count <= EngineDiagnosticLine.maximumBytes)
            if includeDiagnostics { return .diagnostic(line) }
        case .form(let form): return .form(form)
        case .succeeded(let success): return .succeeded(success)
        case .failed(let code): return .failed(code)
        case .serverKey(let sighting): return .serverKey(sighting)
        }
    }
}

@Test func anyConnectPasswordUsesRealTLSAndReturnsEncodedCookie() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start()
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success):
        #expect(success.matchedPin == gateway.pin)
        #expect(success.gatewayAddress.rawValue == gateway.host)
        #expect(success.connectURL.rawValue == "https://\(gateway.host):\(gateway.port)/")
        success.withCookieBytes { #expect(Array($0) == Array("fixture-cookie".utf8)) }
    case .failed(let code): Issue.record("auth failed with \(code)")
    case .form: Issue.record("fully autofilled form crossed the socket")
    case .diagnostic: Issue.record("initial slice must not expose library text")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func twoRealGatewayAuthSessionsInitializeUnderContention() throws {
    let firstGateway = try GatewayFixture()
    defer { withExtendedLifetime(firstGateway) {} }
    let secondGateway = try GatewayFixture()
    defer { withExtendedLifetime(secondGateway) {} }
    let firstRunner = try RunnerFixture()
    defer { withExtendedLifetime(firstRunner) {} }
    let secondRunner = try RunnerFixture()
    defer { withExtendedLifetime(secondRunner) {} }
    let barrier = DispatchSemaphore(value: 0)
    firstGateway.start()
    secondGateway.start()
    firstRunner.start(barrier: barrier)
    secondRunner.start(barrier: barrier)
    try sendStart(to: firstRunner, gateway: firstGateway)
    try sendStart(to: secondRunner, gateway: secondGateway)
    barrier.signal()
    barrier.signal()

    for (runner, gateway) in [(firstRunner, firstGateway), (secondRunner, secondGateway)] {
        let event = try readEvent(from: runner)
        switch consume event {
        case .succeeded(let success):
            #expect(success.matchedPin == gateway.pin)
            success.withCookieBytes { #expect(Array($0) == Array("fixture-cookie".utf8)) }
        case .failed(let code): Issue.record("concurrent authentication failed with \(code)")
        case .form: Issue.record("concurrent autofill produced a prompt")
        case .diagnostic: Issue.record("unexpected diagnostic")
        case .serverKey: Issue.record("unexpected server key")
        }
        try runner.finish()
        try gateway.finish()
    }
}

@Test func anyConnectSameStagePasswordReaskIsRejected() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(rejectPassword: true)
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .authenticationRejected)
    case .succeeded: Issue.record("rejected password was accepted")
    case .form: Issue.record("stored password must not be resubmitted")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aCATrustedWrongPinRejectsRealTLSBeforeAnyHTTPRequest() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let differentKey = try GatewayFixture()
    defer { withExtendedLifetime(differentKey) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    #expect(gateway.pin != differentKey.pin)
    #expect(fake_gateway_ca_trusted(gateway.pointer) == 1)
    gateway.start(expectRejectedTLS: true)
    runner.start()
    try sendStart(to: runner, gateway: gateway, pin: differentKey.pin)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .pinMismatch)
    case .succeeded: Issue.record("wrong pin produced success")
    case .form: Issue.record("wrong pin reached authentication")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

/// Makes the gateway ask for a client certificate, and returns the file with
/// the one it accepts. Its folder goes with `directory`.
private func clientIdentity(for gateway: GatewayFixture, in directory: URL) throws -> RunnerFilePath {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    let path = directory.appendingPathComponent("client.p12").path
    try #require(path.withCString { path in
        "fixture-passphrase".withCString { fake_gateway_require_identity(gateway.pointer, path, $0) }
    } == 0)
    return try #require(RunnerFilePath(rawValue: path))
}

private func expectPinMismatch(from runner: RunnerFixture) throws {
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .pinMismatch)
    case .succeeded: Issue.record("another key produced success")
    case .form: Issue.record("another key reached authentication")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
}

/// PRD #118: the key that the look saw is approved, then the server gets
/// another one. Neither the password nor the client certificate is sent.
@Test func aKeySwappedAfterTheLookGetsNoPasswordAndNoClientCertificate() throws {
    let gateway = try GatewayFixture(rsa: true)
    defer { withExtendedLifetime(gateway) {} }
    let directory = TestFolders.run.appendingPathComponent("runner-identity-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let certificate = try clientIdentity(for: gateway, in: directory)
    gateway.start(expectRejectedTLS: true)
    let look = ServerKeyLook.run(try VPNEndpoint(host: gateway.host, port: Int(gateway.port)))
    var approved: ServerPin?
    if case .serverKey(let sighting) = consume look { approved = sighting.pin }
    try gateway.finish()
    #expect(approved == gateway.pin)

    try #require(fake_gateway_rotate_server_key(gateway.pointer) >= 0)
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(expectRejectedTLS: true)
    runner.start()
    try sendStart(to: runner, gateway: gateway, pin: try #require(approved), certificatePath: certificate,
                  certificatePassphrase: "fixture-passphrase")
    try expectPinMismatch(from: runner)
    try runner.finish()
    try gateway.finish()
    #expect(fake_gateway_client_certificate_seen(gateway.pointer) == 0)
}

/// The library sends the filled form again to the host that an answer to the
/// password names, so the pin has to stop that connection too.
@Test(arguments: [false, true])
func aRedirectToAnotherKeyGetsNoPasswordAndNoClientCertificate(afterThePassword: Bool) throws {
    let gateway = try GatewayFixture(rsa: true)
    defer { withExtendedLifetime(gateway) {} }
    let other = try GatewayFixture(rsa: true)
    defer { withExtendedLifetime(other) {} }
    #expect(gateway.pin != other.pin)
    let directory = TestFolders.run.appendingPathComponent("runner-identity-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let certificate = try clientIdentity(for: gateway, in: directory)
    fake_gateway_request_client_certificate(other.pointer)
    let redirect = "https://\(other.host):\(other.port)/"
    gateway.start(script: afterThePassword
        ? [GatewayStep(xml: loginXML), GatewayStep(xml: "", expected: ["fixture-password"], location: redirect)]
        : [GatewayStep(xml: "", location: redirect)])
    other.start(expectRejectedTLS: true)
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    runner.start()
    try sendStart(to: runner, gateway: gateway, certificatePath: certificate, certificatePassphrase: "fixture-passphrase")
    try expectPinMismatch(from: runner)
    try runner.finish()
    try gateway.finish()
    try other.finish()
    // The approved server did get the certificate, the other one did not.
    #expect(fake_gateway_client_certificate_seen(gateway.pointer) == 1)
    #expect(fake_gateway_client_certificate_seen(other.pointer) == 0)
}

@Test func cancelAsFirstFrameReturnsCancelled() throws {
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    runner.start()
    let request = AuthRunnerRequest.cancel
    let frame = try RunnerFrameCodec.encode(request)
    try RunnerFrameIO.writeFrame(frame, to: runner.app, stream: .appToAuth)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .cancelled)
    case .succeeded: Issue.record("cancel produced success")
    case .form: Issue.record("cancel produced a form")
    case .diagnostic: Issue.record("cancel produced a diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
}

private let challengeXML = """
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
  <auth id="_challenge"><message>Continue fixture-user using fixture-password</message>
    <form method="post" action="/">
      <input type="password" name="otp" label="Answer fixture-password"/>
      <input type="hidden" name="nonce" value="opaque-nonce"/>
      <select name="factor" label="Factor">
        <option value="opaque-first">First method</option>
        <option value="opaque-second">Second method</option>
      </select>
    </form>
  </auth>
</config-auth>
"""

private func send(_ request: borrowing AuthRunnerRequest, to runner: RunnerFixture) throws {
    let frame = try RunnerFrameCodec.encode(request)
    try RunnerFrameIO.writeFrame(frame, to: runner.app, stream: .appToAuth)
}

@Test func challengeResponseMapsIndicesAndRedactsStoredCredentials() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [
        GatewayStep(xml: loginXML),
        GatewayStep(xml: challengeXML, expected: ["fixture-password"]),
        GatewayStep(xml: successXML, expected: ["fixture-code", "opaque-second", "opaque-nonce"]),
    ])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let first = try readEvent(from: runner)
    var prompt: GatewayAuthForm?
    switch consume first {
    case .form(let value): prompt = value
    case .failed(let code): Issue.record("challenge failed with \(code)")
    case .succeeded: Issue.record("challenge was skipped")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    let form = try #require(prompt)
    #expect(form.isSecondFactor)
    #expect(form.promptID.rawValue == 1)
    #expect(Set(form.fields.map(\.name.rawValue)) == Set(["otp", "factor"]))
    #expect(form.message == "Continue <redacted> using <redacted>")
    #expect(form.fields.first { $0.name.rawValue == "otp" }?.label == "Answer <redacted>")
    var response = ChallengeResponse(promptID: form.promptID)
    try response.setText(fixturePassword("fixture-code"), for: GatewayAuthFieldName(rawValue: "otp")!)
    try response.setSelection(1, for: GatewayAuthFieldName(rawValue: "factor")!)
    let request = AuthRunnerRequest.formResponse(response)
    try send(request, to: runner)
    let terminal = try readEvent(from: runner)
    switch consume terminal {
    case .succeeded(let success): success.withCookieBytes { #expect(Array($0) == Array("fixture-cookie".utf8)) }
    case .failed(let code): Issue.record("challenge response failed with \(code)")
    case .form: Issue.record("unexpected extra prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func localhostEndpointReturnsResolvedLiteral() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start()
    runner.start()
    try sendStart(to: runner, gateway: gateway, endpointHost: "localhost")
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success):
        #expect(success.gatewayAddress.rawValue == gateway.host)
        #expect(success.connectURL.host == "localhost")
    case .failed(let code): Issue.record("localhost authentication failed with \(code)")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func interiorNULPasswordIsRefusedBeforeSubmission() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [GatewayStep(xml: loginXML)])
    runner.start()
    try sendStart(to: runner, gateway: gateway, password: "fixture\u{0}password")
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("interior NUL was accepted")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func cancelInterruptsAnHTTPResponseWait() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startHoldingResponse()
    defer { gateway.releaseHeldRequest() }
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    try gateway.waitForHeldRequest()
    let cancel = AuthRunnerRequest.cancel
    try send(cancel, to: runner)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .cancelled)
    case .succeeded: Issue.record("cancelled HTTP wait succeeded")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    gateway.releaseHeldRequest()
    try gateway.finish()
}

@Test func socketEOFInterruptsAnHTTPResponseWait() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startHoldingResponse()
    defer { gateway.releaseHeldRequest() }
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    try gateway.waitForHeldRequest()
    #expect(shutdown(runner.app, SHUT_WR) == 0)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .cancelled)
    case .succeeded: Issue.record("closed input produced success")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    gateway.releaseHeldRequest()
    try gateway.finish()
}

/// The password was sent by then, so the attempt must count as a sign-in.
@Test(arguments: ["openconnect_pkcs12", "openconnect_pem"])
func aGatewayFormNamedLikeTheKeyUnlockIsNotAboutTheCertificate(_ identifier: String) throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let xml = loginXML.replacingOccurrences(of: "<auth id=\"main\">", with: "<auth id=\"\(identifier)\">")
    #expect(xml != loginXML)
    gateway.start(script: [GatewayStep(xml: loginXML), GatewayStep(xml: xml, expected: ["fixture-password"])])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .authenticationRejected)
    case .succeeded: Issue.record("the form was accepted")
    case .form: Issue.record("the form crossed the socket")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aSeventeenthFieldIsRejectedBeforePrompting() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let fields = (0..<17).map { "<input type=\"text\" name=\"field\($0)\" label=\"Field\"/>" }.joined()
    let xml = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"_challenge\"><form method=\"post\" action=\"/\">\(fields)</form></auth></config-auth>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("oversized form succeeded")
    case .form: Issue.record("oversized form crossed the socket")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

private func receivePrompt(from runner: RunnerFixture) throws -> GatewayAuthForm {
    let event = try readEvent(from: runner)
    switch consume event {
    case .form(let form): return form
    case .failed(let code): throw NSError(domain: "fixture-auth", code: 1, userInfo: [NSLocalizedDescriptionKey: code.rawValue])
    case .succeeded: throw NSError(domain: "fixture-auth", code: 2)
    case .diagnostic: throw NSError(domain: "fixture-auth", code: 3)
    case .serverKey: throw NSError(domain: "fixture-auth", code: 4)
    }
}

@Test func cancelWhilePromptingWakesTheCallback() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [GatewayStep(xml: challengeXML)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let prompt = try receivePrompt(from: runner)
    #expect(prompt.isSecondFactor)
    let cancel = AuthRunnerRequest.cancel
    try send(cancel, to: runner)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .cancelled)
    case .succeeded: Issue.record("cancelled prompt succeeded")
    case .form: Issue.record("unexpected prompt after cancel")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aResponseForAnotherPromptTakesTheCrashPath() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [GatewayStep(xml: challengeXML)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let prompt = try receivePrompt(from: runner)
    let response = ChallengeResponse(promptID: ChallengePromptID(rawValue: prompt.promptID.rawValue + 1)!)
    let request = AuthRunnerRequest.formResponse(response)
    try send(request, to: runner)
    try runner.finish(expected: 70)
    var budget = RunnerStreamBudget()
    #expect(throws: RunnerProtocolError.endOfStream) {
        _ = try RunnerFrameIO.readFrame(from: runner.app, stream: .authToApp, budget: &budget)
    }
    try gateway.finish()
}

@Test func aLibraryConnectURLUsesTheFullContractLimit() {
    let prefix = "https://vpn.example.com/"
    let maximum = prefix + String(repeating: "a", count: EngineConnectURL.maximumBytes - prefix.utf8.count)
    #expect(maximum.withCString { AnyConnectAuthentication.connectURL(from: $0)?.rawValue } == maximum)
    let oversized = maximum + "a"
    #expect(oversized.withCString { AnyConnectAuthentication.connectURL(from: $0) } == nil)
}

@Test func encryptedClientCertificateAuthenticatesAgainstRequiredMutualTLS() throws {
    let gateway = try GatewayFixture(rsa: true)
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let directory = TestFolders.run.appendingPathComponent("runner-identity-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    let result = path.withCString { path in
        "fixture-passphrase".withCString { fake_gateway_require_identity(gateway.pointer, path, $0) }
    }
    try #require(result == 0)
    gateway.start(script: [GatewayStep(xml: successXML)])
    runner.start()
    try sendStart(to: runner, gateway: gateway, certificatePath: RunnerFilePath(rawValue: path), certificatePassphrase: "fixture-passphrase")
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success): success.withCookieBytes { #expect(Array($0) == Array("fixture-cookie".utf8)) }
    case .failed(let code): Issue.record("client certificate authentication failed with \(code)")
    case .form: Issue.record("certificate passphrase was exposed as a gateway prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
    #expect(fake_gateway_client_authenticated(gateway.pointer) == 1)
    print("RSA-2048 server + CA keygen: \(fake_gateway_keygen_microseconds(gateway.pointer)) microseconds")
}

@Test func fixtureECDSAP256KeyGenerationIsMeasured() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    print("ECDSA P-256 server + CA keygen: \(fake_gateway_keygen_microseconds(gateway.pointer)) microseconds")
}

private func expectCancelled(_ event: consuming AuthRunnerEvent) {
    switch consume event {
    case .failed(let code): #expect(code == .cancelled)
    case .succeeded: Issue.record("cancel unexpectedly succeeded")
    case .form: Issue.record("unexpected extra form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
}

@Test func seventeenthCallbackCountsAutofilledAndHiddenRounds() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let hidden = """
    <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
      <auth id="repeat"><form method="post" action="/">
        <input type="hidden" name="nonce" value="opaque-nonce"/>
      </form></auth>
    </config-auth>
    """
    gateway.start(script: [GatewayStep(xml: loginXML)] + Array(repeating: GatewayStep(xml: hidden), count: 16))
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("seventeenth callback succeeded")
    case .form: Issue.record("autofilled and hidden rounds must stay local")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [64, 65])
func selectOptionBoundaryIsCheckedBeforePrompting(_ count: Int) throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let options = (0..<count).map { "<option value=\"opaque-\($0)\">Method \($0)</option>" }.joined()
    let xml = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"_challenge\"><form method=\"post\" action=\"/\"><select name=\"factor\" label=\"Factor\">\(options)</select></form></auth></config-auth>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .form(let form):
        #expect(count == 64)
        if case .select(let choices) = form.fields[0].kind { #expect(choices.count == 64) }
        else { Issue.record("select field was not mapped") }
        let cancel = AuthRunnerRequest.cancel
        try send(cancel, to: runner)
        let terminal = try readEvent(from: runner)
        expectCancelled(terminal)
    case .failed(let code): #expect(count == 65); #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("select was skipped")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [128, 129])
func totalOptionBoundaryIsChecked(_ count: Int) throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let counts = count == 128 ? [64, 64] : [64, 64, 1]
    let selects = counts.enumerated().map { field, options in
        let choices = (0..<options).map { "<option value=\"opaque-\(field)-\($0)\">Method \($0)</option>" }.joined()
        return "<select name=\"factor\(field)\" label=\"Factor\">\(choices)</select>"
    }.joined()
    let xml = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"_challenge\"><form method=\"post\" action=\"/\">\(selects)</form></auth></config-auth>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .form(let form):
        #expect(count == 128)
        #expect(form.fields.reduce(0) { sum, field in
            if case .select(let choices) = field.kind { sum + choices.count } else { sum }
        } == 128)
        let cancel = AuthRunnerRequest.cancel
        try send(cancel, to: runner)
        let terminal = try readEvent(from: runner)
        expectCancelled(terminal)
    case .failed(let code): #expect(count == 129); #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("selects were skipped")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [256, 257])
func labelBoundaryIsChecked(_ bytes: Int) throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let label = String(repeating: "L", count: bytes)
    let xml = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"_challenge\"><form method=\"post\" action=\"/\"><input type=\"text\" name=\"answer\" label=\"\(label)\"/></form></auth></config-auth>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .form(let form):
        #expect(bytes == 256)
        #expect(form.fields[0].label.utf8.count == 256)
        let cancel = AuthRunnerRequest.cancel
        try send(cancel, to: runner)
        let terminal = try readEvent(from: runner)
        expectCancelled(terminal)
    case .failed(let code): #expect(bytes == 257); #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("text field was skipped")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [1024, 1025])
func messageBoundaryAppliesEvenToAutofilledForms(_ bytes: Int) throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let message = String(repeating: "M", count: bytes)
    let xml = loginXML.replacingOccurrences(of: "<auth id=\"main\">", with: "<auth id=\"main\"><message>\(message)</message>")
    let script = bytes == 1024 ? [GatewayStep(xml: xml), GatewayStep(xml: successXML)] : [GatewayStep(xml: xml)]
    gateway.start(script: script)
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded: #expect(bytes == 1024)
    case .failed(let code): #expect(bytes == 1025); #expect(code == .unsupportedForm)
    case .form: Issue.record("autofilled form crossed the socket")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aCredentialEqualToASchemaTokenStillAuthenticates() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [GatewayStep(xml: loginXML), GatewayStep(xml: successXML, expected: ["<password>password</password>"])])
    runner.start()
    try sendStart(to: runner, gateway: gateway, password: "password")
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded: break
    case .failed(let code): Issue.record("schema-token credential failed with \(code)")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: 0..<8)
func responseRacingCancelEndsWithOneTerminalFrame(_ iteration: Int) throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [GatewayStep(xml: challengeXML)])
    let trace = FixtureTrace()
    runner.start(trace: { trace.record($0) })
    try sendStart(to: runner, gateway: gateway)
    let prompt = try receivePrompt(from: runner)
    let writeLock = NSLock()
    let cancellationWritten = DispatchSemaphore(value: 0)
    let cancellationResult = FixtureIOResult()
    Thread {
        writeLock.lock()
        let cancel = AuthRunnerRequest.cancel
        do { try send(cancel, to: runner) } catch { cancellationResult.record(error) }
        writeLock.unlock()
        cancellationWritten.signal()
    }.start()
    var response = ChallengeResponse(promptID: prompt.promptID)
    try response.setText(fixturePassword("fixture-code-\(iteration)"), for: GatewayAuthFieldName(rawValue: "otp")!)
    try response.setSelection(1, for: GatewayAuthFieldName(rawValue: "factor")!)
    let request = AuthRunnerRequest.formResponse(response)
    do {
        writeLock.lock()
        defer { writeLock.unlock() }
        try send(request, to: runner)
    } catch RunnerProtocolError.ioFailure(let code) {
        // A cancellation that already completed closes the runner's input.
        #expect(code == EPIPE || code == EINVAL)
    }
    try #require(cancellationWritten.wait(timeout: .now() + 15) == .success)
    try cancellationResult.check()
    let event: AuthRunnerEvent
    do { event = try readEvent(from: runner) }
    catch {
        Issue.record("cancel race receive failed, transitions: \(trace.snapshot())")
        throw error
    }
    expectCancelled(event)
    try runner.finish()
    var budget = RunnerStreamBudget()
    #expect(throws: RunnerProtocolError.endOfStream) {
        _ = try RunnerFrameIO.readFrame(from: runner.app, stream: .authToApp, budget: &budget)
    }
    try gateway.finish()
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["ZEOVPN_CANCEL_STRESS"] == "1"), .timeLimit(.minutes(10)))
func stressResponseCancelRacesInBoundedBatches() async {
    var failures = 0
    for batch in 0..<25 {
        await withTaskGroup(of: Bool.self) { group in
            for offset in 0..<8 {
                let iteration = batch * 8 + offset
                group.addTask {
                    do { try responseRacingCancelEndsWithOneTerminalFrame(iteration); return true }
                    catch { Issue.record("stress iteration \(iteration) failed: \(error)"); return false }
                }
            }
            for await passed in group { if !passed { failures += 1 } }
        }
    }
    #expect(failures == 0, "200 iterations, \(failures) failures")
}

@Test func cancelInterruptsAnUnansweredSecondTLSHandshake() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startHoldingSecondHandshake()
    defer { gateway.releaseHeldRequest() }
    let trace = FixtureTrace()
    runner.start(trace: { trace.record($0) })
    try sendStart(to: runner, gateway: gateway)
    let prompt = try receivePrompt(from: runner)
    var response = ChallengeResponse(promptID: prompt.promptID)
    try response.setText(fixturePassword("fixture-code"), for: GatewayAuthFieldName(rawValue: "otp")!)
    try response.setSelection(0, for: GatewayAuthFieldName(rawValue: "factor")!)
    let request = AuthRunnerRequest.formResponse(response)
    try send(request, to: runner)
    try gateway.waitForHeldRequest()
    // Give the handshake its unanswered transport wait, matching the sampled
    // production hang; the server does not release until after cancellation.
    usleep(100_000)
    let started = ContinuousClock.now
    let cancel = AuthRunnerRequest.cancel
    try send(cancel, to: runner)
    let event = try readEvent(from: runner)
    expectCancelled(event)
    #expect(started.duration(to: .now) < .seconds(2))
    try runner.finish()
    #expect(trace.snapshot().contains("watcher.socketShutdown=0"))
    gateway.releaseHeldRequest()
    try gateway.finish()
}

@Test func cancellationBetweenFormReturnAndConnectNeverVisitsNextCandidate() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try second.startMonitoring()
    first.start(script: [GatewayStep(xml: challengeXML)])
    let trace = FixtureTrace()
    let cancelWritten = DispatchSemaphore(value: 0)
    runner.start(trace: { label in
        trace.record(label)
        if label == "watcher.cancelWrite=0" { cancelWritten.signal() }
        if label == "library.form.return=0" {
            let request = AuthRunnerRequest.cancel
            do { try send(request, to: runner) } catch { Issue.record(error) }
            #expect(cancelWritten.wait(timeout: .now() + 5) == .success)
        }
    })
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [first.pin, second.pin])
    let prompt = try receivePrompt(from: runner)
    var response = ChallengeResponse(promptID: prompt.promptID)
    try response.setText(fixturePassword("fixture-code"), for: GatewayAuthFieldName(rawValue: "otp")!)
    try response.setSelection(0, for: GatewayAuthFieldName(rawValue: "factor")!)
    let request = AuthRunnerRequest.formResponse(response)
    try send(request, to: runner)
    let event = try readEvent(from: runner)
    expectCancelled(event)
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["ZEOVPN_FD_STRESS"] == "1"), .timeLimit(.minutes(10)))
func noInterruptDuplicatesRemainAfterCandidateAndConnectionChurn() throws {
    try anyConnectPasswordUsesRealTLSAndReturnsEncodedCookie() // Initialize shared libraries before baseline.
    let baseline = try FileManager.default.contentsOfDirectory(atPath: "/dev/fd").filter { Int($0) != nil }.count
    for _ in 0..<5 { try anEligibleConnectFailureTriesTheNextCandidate() }
    // Foundation's thread wrapper can retain the final fixture briefly after
    // its semaphore signals. Wait only for wrapper teardown, not socket logic.
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    var remaining = baseline + 1
    repeat {
        remaining = try FileManager.default.contentsOfDirectory(atPath: "/dev/fd").filter { Int($0) != nil }.count
        if remaining > baseline { usleep(10_000) }
    } while remaining > baseline && ContinuousClock.now < deadline
    #expect(remaining == baseline, "open descriptor count: before \(baseline), after \(remaining)")
}

@Test func wrongCertificatePassphraseDoesNotBecomeAGatewayForm() throws {
    #expect(try checkWrongCertificatePassphrase(iteration: 0))
}

private func checkWrongCertificatePassphrase(iteration: Int) throws -> Bool {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let trace = FixtureTrace()
    trace.record("fixture.gatewayPort=\(gateway.port)")
    var load = [Double](repeating: 0, count: 3)
    _ = getloadavg(&load, 3)
    trace.record("fixture.load=\(load[0]),\(load[1]),\(load[2])")
    let directory = TestFolders.run.appendingPathComponent("runner-identity-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    let result = path.withCString { path in
        "fixture-passphrase".withCString { fake_gateway_require_identity(gateway.pointer, path, $0) }
    }
    try #require(result == 0)
    gateway.start(expectRejectedTLS: true)
    runner.start(trace: { trace.record($0) })
    try sendStart(to: runner, gateway: gateway, certificatePath: RunnerFilePath(rawValue: path), certificatePassphrase: "wrong-fixture-passphrase")
    let event = try readEvent(from: runner)
    var rejected = false
    switch consume event {
    case .failed(let code):
        rejected = code == .certificatePassphrase
        if code != .certificatePassphrase {
            trace.record("fixture.serverStage=\(fake_gateway_stage(gateway.pointer))")
            Issue.record("wrong-passphrase iteration \(iteration) transitions: \(trace.snapshot())")
        }
        #expect(code == .certificatePassphrase)
    case .succeeded: Issue.record("wrong certificate passphrase succeeded")
    case .form: Issue.record("library-local key unlock escaped as a gateway form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
    #expect(fake_gateway_client_authenticated(gateway.pointer) == 0)
    if iteration == 0 {
        trace.record("fixture.serverStage=\(fake_gateway_stage(gateway.pointer))")
        print("Wrong-passphrase sample fixed transitions: \(trace.snapshot())")
    }
    return rejected
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["ZEOVPN_PASSPHRASE_STRESS"] == "1"), .timeLimit(.minutes(20)))
func stressWrongCertificatePassphraseWithPhaseEvidence() async {
    var failures = 0
    for batch in 0..<63 {
        await withTaskGroup(of: Bool.self) { group in
            for iteration in (batch * 8)..<min(batch * 8 + 8, 500) {
                group.addTask {
                    do { return try checkWrongCertificatePassphrase(iteration: iteration) }
                    catch { Issue.record("wrong-passphrase iteration \(iteration): \(error)"); return false }
                }
            }
            for await passed in group { if !passed { failures += 1 } }
        }
        if batch % 8 == 0 {
            print("Wrong-passphrase stress progress: \(min((batch + 1) * 8, 500))/500, failures=\(failures)")
            fflush(stdout)
        }
    }
    print("Wrong-passphrase stress: \(failures)/500 failures")
    #expect(failures == 0)
}

@Test func encodedFormOverflowIsRejectedBeforeAnyFormFrame() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let optionLabel = String(repeating: "&quot;", count: GatewayAuthForm.maximumOptionLabelBytes)
    let label = String(repeating: "&quot;", count: GatewayAuthForm.maximumLabelBytes)
    let selects = (0..<2).map { field in
        let options = (0..<64).map { "<option value=\"opaque-\(field)-\($0)\">\(optionLabel)</option>" }.joined()
        return "<select name=\"factor\(field)\" label=\"\(label)\">\(options)</select>"
    }.joined()
    let texts = (0..<14).map { "<input type=\"text\" name=\"answer\($0)\" label=\"\(label)\"/>" }.joined()
    let xml = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"_challenge\"><form method=\"post\" action=\"/\">\(selects)\(texts)</form></auth></config-auth>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .unsupportedForm)
    case .form: Issue.record("encoded form over the frame cap crossed the socket")
    case .succeeded: Issue.record("oversized form succeeded")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

private let gpPrelogin = "<prelogin-response><username-label>Username</username-label><password-label>Password</password-label></prelogin-response>"

private let gpSuccess = "<jnlp><application-desc>" +
    ["", "fixture-gp-cookie", "fixture-persistent", "vpn.example.com", "fixture-user", "", "fixture-config", "example.com", "", "", "", "", "tunnel", "", "4100", "", "", "", "", "", ""].map {
        "<argument>\($0)</argument>"
    }.joined() + "</application-desc></jnlp>"

private let gpChallenge = "<challenge><user>fixture-user</user><inputstr>opaque-challenge</inputstr><respmsg>Second factor</respmsg></challenge>"

@Test func globalProtectGatewayAutofillsThenAlwaysPromptsForChallenge() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(script: [
        GatewayStep(xml: gpPrelogin, expected: ["/ssl-vpn/prelogin.esp"]),
        GatewayStep(xml: gpChallenge, expected: ["user=fixture-user", "passwd=fixture-password"]),
        GatewayStep(xml: gpSuccess, expected: ["passwd=fixture-code", "inputStr=opaque-challenge"]),
    ])
    runner.start()
    try sendStart(to: runner, gateway: gateway, engineProtocol: .globalProtect, gpEntry: .gateway)
    let form = try receivePrompt(from: runner)
    #expect(form.isSecondFactor)
    #expect(form.fields.map(\.name.rawValue) == ["passwd"])
    var response = ChallengeResponse(promptID: form.promptID)
    try response.setText(fixturePassword("fixture-code"), for: form.fields[0].name)
    let request = AuthRunnerRequest.formResponse(response)
    try send(request, to: runner)
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success):
        success.withCookieBytes { bytes in
            #expect(bytes.starts(with: "authcookie=fixture-gp-cookie".utf8))
        }
    case .failed(let code): Issue.record("GP authentication failed with \(code)")
    case .form: Issue.record("unexpected extra GP form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func globalProtectSAMLIsClassifiedBeforeAForm() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let request = Data("https://vpn.example.com/signin".utf8).base64EncodedString()
    let xml = "<prelogin-response><saml-auth-method>REDIRECT</saml-auth-method><saml-request>\(request)</saml-request></prelogin-response>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway, engineProtocol: .globalProtect, gpEntry: .gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .samlRequired)
    case .succeeded: Issue.record("SAML succeeded")
    case .form: Issue.record("SAML was exposed as a password form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func anSSOFieldIsRefusedThroughTheRealLibrary() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let xml = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"main\"><form method=\"post\" action=\"/\"><input type=\"sso\" name=\"token\" label=\"SSO\"/></form></auth></config-auth>"
    gateway.start(script: [GatewayStep(xml: xml)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .samlRequired)
    case .succeeded: Issue.record("SSO succeeded")
    case .form: Issue.record("SSO field crossed the socket")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func globalProtectPortalAndGatewayUseSeparateAutofillStages() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let portal = """
    <policy><portal-name>Work VPN</portal-name><gateways><external><list>
      <entry name="\(gateway.host):\(gateway.port)"><description>Gateway A</description></entry>
    </list></external></gateways></policy>
    """
    let rejected = "<response status=\"error\"><error>Invalid credentials</error></response>"
    gateway.start(script: [
        GatewayStep(xml: gpPrelogin, expected: ["/global-protect/prelogin.esp"]),
        GatewayStep(xml: portal, expected: ["/global-protect/getconfig.esp", "passwd=fixture-password"]),
        GatewayStep(xml: rejected, expected: ["/ssl-vpn/login.esp", "passwd=fixture-password"], status: 512),
        GatewayStep(xml: gpPrelogin, expected: ["/ssl-vpn/prelogin.esp"]),
        GatewayStep(xml: gpSuccess, expected: ["/ssl-vpn/login.esp", "passwd=fixture-password"]),
    ])
    runner.start()
    try sendStart(to: runner, gateway: gateway, engineProtocol: .globalProtect, gpEntry: .portal)
    let selection = try receivePrompt(from: runner)
    #expect(selection.formID.rawValue == "_portal")
    #expect(selection.fields.count == 1)
    var response = ChallengeResponse(promptID: selection.promptID)
    try response.setSelection(0, for: selection.fields[0].name)
    let request = AuthRunnerRequest.formResponse(response)
    try send(request, to: runner)
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success): success.withCookieBytes { #expect($0.starts(with: "authcookie=fixture-gp-cookie".utf8)) }
    case .failed(let code): Issue.record("portal/gateway authentication failed with \(code)")
    case .form: Issue.record("gateway credential should autofill in its own stage")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func globalProtectGatewaySameStageReaskIsRejected() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let rejected = "<response status=\"error\"><error>Invalid credentials</error></response>"
    gateway.start(script: [GatewayStep(xml: gpPrelogin), GatewayStep(xml: rejected, expected: ["passwd=fixture-password"], status: 512)])
    runner.start()
    try sendStart(to: runner, gateway: gateway, engineProtocol: .globalProtect, gpEntry: .gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .authenticationRejected)
    case .succeeded: Issue.record("same-stage rejection succeeded")
    case .form: Issue.record("same-stage stored password was offered again")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

private final class RefusingEndpoint {
    let descriptor: Int32
    let endpoint: VPNEndpoint

    init(host: String) throws {
        // A bound, non-listening TCP socket blackholes SYNs on this host.
        // Keep a UDP lease below the automatic TCP ephemeral range instead,
        // confirm TCP is free, then close only TCP so the kernel sends RST.
        for port in 16_384..<32_768 {
            let udp = socket(AF_INET, SOCK_DGRAM, 0)
            let tcp = socket(AF_INET, SOCK_STREAM, 0)
            try #require(udp >= 0 && tcp >= 0)
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
            address.sin_port = UInt16(port).bigEndian
            let reserved = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(udp, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 &&
                    bind(tcp, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
                }
            }
            close(tcp)
            if reserved {
                descriptor = udp
                endpoint = try VPNEndpoint(host: host, port: port)
                return
            }
            close(udp)
        }
        throw RunnerProtocolError.ioFailure(errno: EADDRINUSE)
    }

    deinit { close(descriptor) }
}

@Test func anEligibleConnectFailureTriesTheNextCandidate() throws {
    let trace = FixtureTrace()
    #expect(try checkEligibleFailover(iteration: 0, trace: trace))
}

private func checkEligibleFailover(iteration: Int, trace: FixtureTrace, earlierPause: useconds_t = 0) throws -> Bool {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let refused = try RefusingEndpoint(host: gateway.host)
    defer { withExtendedLifetime(refused) {} }
    let runner = try RunnerFixture(receiveSeconds: earlierPause == 0 ? 15 : 30)
    defer { withExtendedLifetime(runner) {} }
    let refusedPort = refused.endpoint.port
    trace.record("fixture.refusedPort=\(refused.endpoint.port)")
    trace.record("fixture.gatewayPort=\(gateway.port)")
    var load = [Double](repeating: 0, count: 3)
    _ = getloadavg(&load, 3)
    trace.record("fixture.load=\(load[0]),\(load[1]),\(load[2])")
    runner.start(routeProbe: { endpoint in
        if endpoint.port == refusedPort {
            if earlierPause > 0 {
                trace.record("fixture.earlierCandidate.pause")
                usleep(earlierPause)
                #expect(fake_gateway_stage(gateway.pointer) == 0)
            }
            gateway.start()
            trace.record("fixture.gateway.started")
        }
        return RouteProbe.isUnusable(endpoint)
    }, trace: { trace.record($0) })
    try sendStart(to: runner, gateway: gateway, endpoints: [refused.endpoint, VPNEndpoint(host: gateway.host, port: Int(gateway.port))])
    let event: AuthRunnerEvent
    do { event = try readEvent(from: runner) }
    catch {
        trace.record("fixture.serverStage=\(fake_gateway_stage(gateway.pointer))")
        _ = shutdown(runner.app, SHUT_WR)
        try? runner.finish()
        try? gateway.finish()
        Issue.record("failover iteration \(iteration) receive error \(error); fixed transitions: \(trace.snapshot())")
        throw error
    }
    var succeeded = false
    switch consume event {
    case .succeeded(let success):
        succeeded = success.connectURL.port == gateway.port
        #expect(succeeded)
    case .failed(let code):
        trace.record("fixture.serverStage=\(fake_gateway_stage(gateway.pointer))")
        Issue.record("failover iteration \(iteration) failed with \(code); fixed transitions: \(trace.snapshot())")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
    if iteration == 0 { print("Eligible failover sample fixed transitions: \(trace.snapshot())") }
    return succeeded
}

@Test func nextGatewayDeadlineStartsOnlyWhenFailoverSelectsIt() throws {
    let trace = FixtureTrace()
    #expect(try checkEligibleFailover(iteration: 0, trace: trace, earlierPause: 11_000_000))
}

@Test func theRefusingEndpointReturnsRealECONNREFUSEDUnderOneSecond() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let refused = try RefusingEndpoint(host: gateway.host)
    defer { withExtendedLifetime(refused) {} }
    let client = socket(AF_INET, SOCK_STREAM, 0)
    try #require(client >= 0)
    defer { close(client) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    address.sin_port = refused.endpoint.port.bigEndian
    let started = ContinuousClock.now
    let result = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(client, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    let code = errno
    #expect(result == -1)
    #expect(code == ECONNREFUSED)
    #expect(started.duration(to: .now) < .seconds(1))
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["ZEOVPN_FAILOVER_STRESS"] == "1"), .timeLimit(.minutes(20)))
func stressEligibleFailoverWithFixedTraces() async {
    var failures = 0
    for batch in 0..<63 {
        await withTaskGroup(of: Bool.self) { group in
            for iteration in (batch * 8)..<min(batch * 8 + 8, 500) {
                group.addTask {
                    let trace = FixtureTrace()
                    do { return try checkEligibleFailover(iteration: iteration, trace: trace) }
                    catch { return false }
                }
            }
            for await succeeded in group { if !succeeded { failures += 1 } }
        }
        if batch % 8 == 0 {
            print("Eligible failover stress progress: \(min((batch + 1) * 8, 500))/500, failures=\(failures)")
            fflush(stdout)
        }
    }
    print("Eligible failover stress: \(failures)/500 failures (maximum 8 concurrent, fixed traces on failure)")
    #expect(failures == 0)
}

@Test func exhaustedConnectFailuresAreGatewayUnreachable() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let refused = try RefusingEndpoint(host: gateway.host)
    defer { withExtendedLifetime(refused) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    runner.start()
    try sendStart(to: runner, gateway: gateway, endpoints: [refused.endpoint])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .gatewayUnreachable)
    case .succeeded: Issue.record("refused connection succeeded")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
}

/// Automatic reconnect does not count a try that ended as unreachable during
/// sign-in as a sign-in attempt, because no password was sent. So a network
/// that fails after the password must never be reported as unreachable, and
/// must not send the password to the next candidate.
@Test(arguments: [OpenConnectProtocol.anyConnect, .globalProtect])
func aNetworkLostAfterThePasswordIsNotReportedAsUnreachable(engineProtocol: OpenConnectProtocol) throws {
    let gateway = try GatewayFixture(canStopListening: true)
    defer { withExtendedLifetime(gateway) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try second.startMonitoring()
    let isGlobalProtect = engineProtocol == .globalProtect
    gateway.startLosingTheNetworkAfterThePassword(form: isGlobalProtect ? gpPrelogin : loginXML)
    runner.start()
    let endpoints = try [
        VPNEndpoint(host: gateway.host, port: Int(gateway.port)),
        VPNEndpoint(host: second.host, port: Int(second.port)),
    ]
    try sendStart(
        to: runner, gateway: gateway, engineProtocol: engineProtocol, gpEntry: isGlobalProtect ? .gateway : nil,
        endpoints: endpoints, pins: [gateway.pin, second.pin]
    )
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .engineExited)
    case .succeeded: Issue.record("a lost network succeeded")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func aRouteUnusableCandidateControlsTheExhaustedFailureCode() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let refused = try RefusingEndpoint(host: gateway.host)
    defer { withExtendedLifetime(refused) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    runner.start(routeProbe: { endpoint in
        RouteProbe.isUnusable(endpoint, connectCall: { _, _, _ in errno = EADDRNOTAVAIL; return -1 })
    })
    try sendStart(to: runner, gateway: gateway, endpoints: [refused.endpoint])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .gatewayRouteUnusable)
    case .succeeded: Issue.record("unusable route succeeded")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
}

@Test func aPinFailureNeverCrossesToTheNextCandidate() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    try second.startMonitoring()
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    first.start(expectRejectedTLS: true)
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [second.pin])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .pinMismatch)
    case .succeeded: Issue.record("pin failure crossed to another candidate")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func anAuthenticationRejectionNeverCrossesToTheNextCandidate() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    try second.startMonitoring()
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let trace = FixtureTrace()
    trace.record("fixture.gatewayPort=\(first.port)")
    first.start(rejectPassword: true)
    runner.start(trace: { trace.record($0) })
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [first.pin, second.pin])
    let event: AuthRunnerEvent
    do { event = try readEvent(from: runner) }
    catch {
        trace.record("fixture.serverStage=\(fake_gateway_stage(first.pointer))")
        Issue.record("authentication-rejection receive error \(error); fixed transitions: \(trace.snapshot())")
        throw error
    }
    switch consume event {
    case .failed(let code): #expect(code == .authenticationRejected)
    case .succeeded: Issue.record("authentication rejection crossed candidates")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func configuredAuthGroupIsSelectedBeforeCredentialsAreFilled() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let selection = """
    <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
      <auth id="main"><form method="post" action="/">
        <select name="group_list" label="Group">
          <option value="GroupA">Group A</option><option value="GroupB">Group B</option>
        </select>
        <input type="text" name="username" label="User"/>
        <input type="password" name="password" label="Password"/>
      </form></auth>
    </config-auth>
    """
    gateway.start(script: [
        GatewayStep(xml: selection),
        GatewayStep(xml: loginXML, expected: ["GroupB"], forbidden: ["fixture-password", "fixture-user"]),
        GatewayStep(xml: successXML, expected: ["fixture-password", "fixture-user"]),
    ])
    runner.start()
    try sendStart(to: runner, gateway: gateway, authGroup: OpenConnectAuthGroup(rawValue: "GroupB"))
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded: break
    case .failed(let code): Issue.record("configured group failed with \(code)")
    case .form: Issue.record("configured group was not selected")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aSAMLFailureNeverCrossesToTheNextCandidate() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    try second.startMonitoring()
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let request = Data("https://vpn.example.com/signin".utf8).base64EncodedString()
    first.start(script: [GatewayStep(xml: "<prelogin-response><saml-auth-method>REDIRECT</saml-auth-method><saml-request>\(request)</saml-request></prelogin-response>")])
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, engineProtocol: .globalProtect, gpEntry: .gateway, endpoints: endpoints, pins: [first.pin, second.pin])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .samlRequired)
    case .succeeded: Issue.record("SAML failure crossed candidates")
    case .form: Issue.record("SAML became an interactive form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func anUnknownPostCertificateFailureIsTerminal() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    try second.startMonitoring()
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    first.start(script: [GatewayStep(xml: "unknown", status: 599), GatewayStep(xml: "unknown", status: 599)])
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [first.pin, second.pin])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .engineExited)
    case .succeeded: Issue.record("unknown failure crossed candidates")
    case .form: Issue.record("unexpected form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func aPreCertificateTLSTransportFailureTriesTheNextCandidate() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try first.startMonitoring() // Close each accepted connection before TLS.
    second.start()
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [first.pin, second.pin])
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success): #expect(success.connectURL.port == second.port)
    case .failed(let code): Issue.record("pre-certificate TLS failover failed with \(code)")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try #require(fake_gateway_monitor_stop(first.pointer) == 0)
    #expect(fake_gateway_connections(first.pointer) > 0)
    try second.finish()
}

@Test func aResolutionFailureTriesTheNextCandidate() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let absent = try VPNEndpoint(host: UUID().uuidString.lowercased() + ".invalid", port: 443)
    gateway.start()
    runner.start()
    try sendStart(to: runner, gateway: gateway, endpoints: [absent, VPNEndpoint(host: gateway.host, port: Int(gateway.port))])
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success): #expect(success.connectURL.port == gateway.port)
    case .failed(let code): Issue.record("resolution failover failed with \(code)")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aFastKernelConnectTimeoutTriesTheNextCandidate() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    try #require(listener >= 0)
    defer { close(listener) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    let bound = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    try #require(bound == 0)
    // XNU disables SYN cookies for a listener explicitly bound to a loopback
    // interface (among other cases). Without this, macOS 27 answers a full
    // backlog with cookies or a reset instead of dropping the SYN, so no
    // connect times out.
    var loopback = if_nametoindex("lo0")
    try #require(loopback != 0)
    try #require(setsockopt(listener, IPPROTO_IP, IP_BOUND_IF, &loopback, socklen_t(MemoryLayout.size(ofValue: loopback))) == 0)
    try #require(listen(listener, 1) == 0)
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let named = withUnsafeMutablePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listener, $0, &length) }
    }
    try #require(named == 0)
    // One established client fills the unaccepted backlog on macOS. A probe
    // client with a kernel deadline proves saturation before the runner test.
    var fillers: [Int32] = []
    defer { fillers.forEach { close($0) } }
    var saturationConfirmed = false
    for _ in 0..<8 {
        let client = socket(AF_INET, SOCK_STREAM, 0)
        try #require(client >= 0)
        var timeout: Int32 = 1
        try #require(setsockopt(client, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &timeout, socklen_t(MemoryLayout<Int32>.size)) == 0)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(client, $0, length) }
        }
        let code = errno
        if connected == 0 { fillers.append(client) }
        else {
            close(client)
            try #require(code == ETIMEDOUT)
            saturationConfirmed = true
            break
        }
    }
    try #require(saturationConfirmed)
    let timeoutEndpoint = try VPNEndpoint(host: gateway.host, port: Int(UInt16(bigEndian: address.sin_port)))
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start()
    runner.start(socketSetup: { descriptor in
        var current: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        #expect(getsockopt(descriptor, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &current, &size) == 0)
        #expect(current == AuthControl.tcpConnectTimeoutSeconds)
        var timeout: Int32 = 1
        #expect(setsockopt(descriptor, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &timeout, socklen_t(MemoryLayout<Int32>.size)) == 0)
    })
    try sendStart(to: runner, gateway: gateway, endpoints: [timeoutEndpoint, VPNEndpoint(host: gateway.host, port: Int(gateway.port))])
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded(let success): #expect(success.connectURL.port == gateway.port)
    case .failed(let code): Issue.record("connect-timeout failover failed with \(code)")
    case .form: Issue.record("unexpected form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func theTCPConnectDeadlineDoesNotInterruptAnEstablishedTLSHandshake() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startHoldingSecondHandshake()
    defer { gateway.releaseHeldRequest() }
    runner.start(socketSetup: { descriptor in
        var timeout: Int32 = 1
        #expect(setsockopt(descriptor, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &timeout, socklen_t(MemoryLayout<Int32>.size)) == 0)
    })
    try sendStart(to: runner, gateway: gateway)
    let prompt = try receivePrompt(from: runner)
    var response = ChallengeResponse(promptID: prompt.promptID)
    try response.setText(fixturePassword("fixture-code"), for: GatewayAuthFieldName(rawValue: "otp")!)
    try response.setSelection(0, for: GatewayAuthFieldName(rawValue: "factor")!)
    try send(AuthRunnerRequest.formResponse(response), to: runner)
    try gateway.waitForHeldRequest()
    usleep(2_000_000)
    #expect(!runner.hasFinished)
    try send(AuthRunnerRequest.cancel, to: runner)
    expectCancelled(try readEvent(from: runner))
    try runner.finish()
    gateway.releaseHeldRequest()
    try gateway.finish()
}

@Test func realAuthPublicFieldsRedactEveryHeldCredentialAndKeepOnlyTheSecretCookiePath() throws {
    let markers = ["PASSWORD_SENTINEL", "PASSPHRASE_SENTINEL", "USERNAME_SENTINEL", "HIDDEN_SENTINEL", "ANSWER_SENTINEL", "COOKIE_SENTINEL"]
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let directory = TestFolders.run.appendingPathComponent("auth-sentinels-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    try #require(path.withCString { path in markers[1].withCString { fake_gateway_require_identity(gateway.pointer, path, $0) } } == 0)
    let echoes = markers.prefix(4).joined(separator: " ")
    let firstChallenge = """
    <config-auth client="vpn" type="auth-request"><auth id="_challenge">
    <message>\(echoes)</message><banner>\(echoes)</banner><error>\(echoes)</error>
    <form method="post" action="/">
    <input type="hidden" name="nonce" value="HIDDEN_SENTINEL"/>
    <input type="password" name="otp" label="\(echoes)"/>
    <select name="factor" label="\(echoes)"><option value="opaque">\(echoes)</option></select>
    </form></auth></config-auth>
    """
    let secondChallenge = firstChallenge.replacingOccurrences(of: echoes, with: echoes + " ANSWER_SENTINEL")
    let success = successXML.replacingOccurrences(of: "fixture-cookie", with: markers[5])
    gateway.start(script: [
        GatewayStep(xml: loginXML),
        GatewayStep(xml: firstChallenge, expected: [markers[0], markers[2]]),
        GatewayStep(xml: secondChallenge, expected: [markers[3], markers[4]]),
        GatewayStep(xml: success, expected: [markers[4]]),
    ])
    runner.start()
    try sendStart(to: runner, gateway: gateway, password: markers[0], certificatePath: RunnerFilePath(rawValue: path), certificatePassphrase: markers[1], username: markers[2])
    var forms = 0
    var finished = false
    while !finished {
        let event = try readEvent(from: runner, includeDiagnostics: true)
        switch consume event {
        case .diagnostic(let line): expectPublicFieldsExclude([line.rawValue], markers: markers)
        case .form(let form):
            forms += 1
            expectFormFieldsExclude(form, markers: markers)
            #expect(form.message?.contains("<redacted>") == true)
            var response = ChallengeResponse(promptID: form.promptID)
            try response.setText(fixturePassword(markers[4]), for: GatewayAuthFieldName(rawValue: "otp")!)
            try response.setSelection(0, for: GatewayAuthFieldName(rawValue: "factor")!)
            try send(AuthRunnerRequest.formResponse(response), to: runner)
        case .succeeded(let success):
            expectPublicFieldsExclude([success.connectURL.rawValue, success.gatewayAddress.rawValue, success.matchedPin.rawValue], markers: markers)
            success.withCookieBytes { #expect($0.elementsEqual(markers[5].utf8)) }
            finished = true
        case .failed(let code):
            expectPublicFieldsExclude([code.rawValue], markers: markers)
            Issue.record("sentinel authentication failed with \(code)")
            finished = true
        case .serverKey: Issue.record("unexpected server key")
        }
    }
    #expect(forms == 2)
    try runner.finish(); try gateway.finish()
}

@Test(arguments: [401, 403])
func globalProtectHTTPAuthErrorsStayTerminal(_ status: Int) throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try second.startMonitoring()
    first.start(script: [GatewayStep(xml: gpPrelogin), GatewayStep(xml: "rejected", status: status)])
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, engineProtocol: .globalProtect, gpEntry: .gateway, endpoints: endpoints, pins: [first.pin, second.pin])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .engineExited) // v9.21 http.c:989-992 distinguishes these from GP 512.
    case .succeeded: Issue.record("HTTP authentication failure succeeded")
    case .form: Issue.record("unexpected form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func aLaterIneligibleFailureOverridesAnEarlierUnusableRoute() throws {
    let gateway = try GatewayFixture()
    defer { withExtendedLifetime(gateway) {} }
    let differentKey = try GatewayFixture()
    defer { withExtendedLifetime(differentKey) {} }
    let refused = try RefusingEndpoint(host: gateway.host)
    defer { withExtendedLifetime(refused) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let trace = FixtureTrace()
    trace.record("fixture.refusedPort=\(refused.endpoint.port)")
    trace.record("fixture.gatewayPort=\(gateway.port)")
    gateway.start(expectRejectedTLS: true)
    runner.start(routeProbe: { endpoint in
        RouteProbe.isUnusable(endpoint, connectCall: { _, _, _ in errno = EADDRNOTAVAIL; return -1 })
    }, trace: { trace.record($0) })
    try sendStart(to: runner, gateway: gateway, endpoints: [refused.endpoint, VPNEndpoint(host: gateway.host, port: Int(gateway.port))], pins: [differentKey.pin])
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code):
        if code != .pinMismatch {
            trace.record("fixture.serverStage=\(fake_gateway_stage(gateway.pointer))")
            Issue.record("ineligible-after-route transitions: \(trace.snapshot())")
        }
        #expect(code == .pinMismatch)
    case .succeeded: Issue.record("pin failure succeeded")
    case .form: Issue.record("unexpected form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [false, true])
func cancelledAndUnsupportedFormsNeverVisitTheNextCandidate(_ cancel: Bool) throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try second.startMonitoring()
    let fields = (0..<17).map { "<input type=\"text\" name=\"field\($0)\" label=\"Field\"/>" }.joined()
    let oversized = "<config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"_challenge\"><form method=\"post\" action=\"/\">\(fields)</form></auth></config-auth>"
    first.start(script: [GatewayStep(xml: cancel ? challengeXML : oversized)])
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [first.pin, second.pin])
    if cancel {
        _ = try receivePrompt(from: runner)
        let request = AuthRunnerRequest.cancel
        try send(request, to: runner)
    }
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == (cancel ? .cancelled : .unsupportedForm))
    case .succeeded: Issue.record("terminal form failure crossed candidates")
    case .form: Issue.record("unexpected extra form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try first.finish()
    try second.finishMonitoring(expected: 0)
}

@Test func aTLSFailureAfterAFormCallbackIsTerminal() throws {
    let first = try GatewayFixture()
    defer { withExtendedLifetime(first) {} }
    let second = try GatewayFixture()
    defer { withExtendedLifetime(second) {} }
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try second.startMonitoring()
    first.start(script: [GatewayStep(xml: loginXML)])
    runner.start()
    let endpoints = try [VPNEndpoint(host: first.host, port: Int(first.port)), VPNEndpoint(host: second.host, port: Int(second.port))]
    try sendStart(to: runner, gateway: first, endpoints: endpoints, pins: [first.pin, second.pin])
    try first.finish()
    try first.startMonitoring() // Abort the next TLS connection after the accepted pin/form.
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .engineExited)
    case .succeeded: Issue.record("post-form TLS failure crossed candidates")
    case .form: Issue.record("unexpected form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    case .serverKey: Issue.record("unexpected server key")
    }
    try runner.finish()
    try #require(fake_gateway_monitor_stop(first.pointer) == 0)
    #expect(fake_gateway_connections(first.pointer) > 0)
    try second.finishMonitoring(expected: 0)
}

@Test func aGPChallengePasswordFieldNeverAutofillsAnUnusedStoredSlot() throws {
    let runner = try RunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let start = try AuthStartRequest(
        engineProtocol: .globalProtect, gpEntry: .gateway, authGroup: nil,
        username: VPNUsername(rawValue: "fixture-user"),
        endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
        serverPins: [ServerPin(rawValue: "pin-sha256:" + Data(repeating: 1, count: 32).base64EncodedString())!],
        clientCertificatePath: nil, loginPassword: fixturePassword("fixture-password"), certificatePassphrase: nil
    )
    // A callback fixture pins the password-typed field independently of the
    // library's token-mode-dependent construction of a preceding login form.
    runner.startFormTest(secrets: RunnerSecretHandoff(start))
    let challenge = try receivePrompt(from: runner)
    #expect(challenge.isSecondFactor)
    #expect(challenge.fields[0].name.rawValue == "passwd")
    #expect(challenge.fields[0].kind == .password)
    var lastAnswer = ChallengeResponse(promptID: challenge.promptID)
    try lastAnswer.setText(fixturePassword("fixture-final-code"), for: challenge.fields[0].name)
    let lastRequest = AuthRunnerRequest.formResponse(lastAnswer)
    try send(lastRequest, to: runner)
    try runner.finish()
}
