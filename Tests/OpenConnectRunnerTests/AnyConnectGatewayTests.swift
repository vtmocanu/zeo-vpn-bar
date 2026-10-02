import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
@testable import OpenConnectRunnerCore
import Testing
import VPNCore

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

    init() throws {
        var error: Int32 = 0
        let created = fake_gateway_new(&error)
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
                let rejectedBeforeHTTP = result != 0 && fake_gateway_request_bytes(self.pointer) == 0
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
                if result != 0 { break }
                result = step.xml.withCString { fake_gateway_respond(self.pointer, $0) }
                if result != 0 { break }
            }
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

    func waitForHeldRequest() throws {
        try #require(requestArrived.wait(timeout: .now() + 15) == .success)
    }

    func releaseHeldRequest() { releaseResponse.signal() }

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

    init() throws {
        var pair: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        app = pair[0]
        runner = pair[1]
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        for descriptor in pair {
            try #require(setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
            try #require(setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
        }
    }

    func start(barrier: DispatchSemaphore? = nil) {
        Thread {
            barrier?.wait()
            let result = OpenConnectRunnerMain.runAuth(on: self.runner)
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
    certificatePath: RunnerFilePath? = nil, certificatePassphrase: String? = nil
) throws {
    var passphrase: SecretBytes?
    if let certificatePassphrase { passphrase = try fixturePassword(certificatePassphrase) }
    let start = try AuthStartRequest(
        engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
        username: VPNUsername(rawValue: "fixture-user"),
        endpoints: [VPNEndpoint(host: endpointHost ?? gateway.host, port: Int(gateway.port))],
        serverPins: [pin ?? gateway.pin], clientCertificatePath: certificatePath,
        loginPassword: fixturePassword(password), certificatePassphrase: passphrase.take()
    )
    let request = AuthRunnerRequest.authStart(start)
    let frame = try RunnerFrameCodec.encode(request)
    try RunnerFrameIO.writeFrame(frame, to: runner.app, stream: .appToAuth)
}

private func readEvent(from runner: RunnerFixture) throws -> AuthRunnerEvent {
    var budget = RunnerStreamBudget()
    let frame = try RunnerFrameIO.readFrame(from: runner.app, stream: .authToApp, budget: &budget)
    var result: AuthRunnerEvent?
    try frame.withUnsafeBytes { result = try RunnerFrameCodec.decodeAuthEvent($0) }
    return result.take()!
}

@Test func anyConnectPasswordUsesRealTLSAndReturnsEncodedCookie() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test func twoRealGatewayAuthSessionsInitializeUnderContention() throws {
    let firstGateway = try GatewayFixture()
    let secondGateway = try GatewayFixture()
    let firstRunner = try RunnerFixture()
    let secondRunner = try RunnerFixture()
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
        }
        try runner.finish()
        try gateway.finish()
    }
}

@Test func anyConnectSameStagePasswordReaskIsRejected() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
    gateway.start(rejectPassword: true)
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .authenticationRejected)
    case .succeeded: Issue.record("rejected password was accepted")
    case .form: Issue.record("stored password must not be resubmitted")
    case .diagnostic: Issue.record("unexpected diagnostic")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aCATrustedWrongPinRejectsRealTLSBeforeAnyHTTPRequest() throws {
    let gateway = try GatewayFixture()
    let differentKey = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test func cancelAsFirstFrameReturnsCancelled() throws {
    let runner = try RunnerFixture()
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
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test func localhostEndpointReturnsResolvedLiteral() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test func interiorNULPasswordIsRefusedBeforeSubmission() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
    gateway.start(script: [GatewayStep(xml: loginXML)])
    runner.start()
    try sendStart(to: runner, gateway: gateway, password: "fixture\u{0}password")
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .unsupportedForm)
    case .succeeded: Issue.record("interior NUL was accepted")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func cancelInterruptsAnHTTPResponseWait() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    gateway.releaseHeldRequest()
    try gateway.finish()
}

@Test func socketEOFInterruptsAnHTTPResponseWait() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    gateway.releaseHeldRequest()
    try gateway.finish()
}

@Test func aSeventeenthFieldIsRejectedBeforePrompting() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
}

@Test func cancelWhilePromptingWakesTheCallback() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aResponseForAnotherPromptTakesTheCrashPath() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("runner-identity-" + UUID().uuidString)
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
    }
    try runner.finish()
    try gateway.finish()
    #expect(fake_gateway_client_authenticated(gateway.pointer) == 1)
}

private func expectCancelled(_ event: consuming AuthRunnerEvent) {
    switch consume event {
    case .failed(let code): #expect(code == .cancelled)
    case .succeeded: Issue.record("cancel unexpectedly succeeded")
    case .form: Issue.record("unexpected extra form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    }
}

@Test func seventeenthCallbackCountsAutofilledAndHiddenRounds() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [64, 65])
func selectOptionBoundaryIsCheckedBeforePrompting(_ count: Int) throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [128, 129])
func totalOptionBoundaryIsChecked(_ count: Int) throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [256, 257])
func labelBoundaryIsChecked(_ bytes: Int) throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: [1024, 1025])
func messageBoundaryAppliesEvenToAutofilledForms(_ bytes: Int) throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}

@Test func aCredentialEqualToASchemaTokenStillAuthenticates() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
    gateway.start(script: [GatewayStep(xml: loginXML), GatewayStep(xml: successXML, expected: ["<password>password</password>"])])
    runner.start()
    try sendStart(to: runner, gateway: gateway, password: "password")
    let event = try readEvent(from: runner)
    switch consume event {
    case .succeeded: break
    case .failed(let code): Issue.record("schema-token credential failed with \(code)")
    case .form: Issue.record("unexpected prompt")
    case .diagnostic: Issue.record("unexpected diagnostic")
    }
    try runner.finish()
    try gateway.finish()
}

@Test(arguments: 0..<8)
func responseRacingCancelEndsWithOneTerminalFrame(_ iteration: Int) throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
    gateway.start(script: [GatewayStep(xml: challengeXML)])
    runner.start()
    try sendStart(to: runner, gateway: gateway)
    let prompt = try receivePrompt(from: runner)
    let writeLock = NSLock()
    let cancellationWritten = DispatchSemaphore(value: 0)
    Thread {
        writeLock.lock()
        let cancel = AuthRunnerRequest.cancel
        try? send(cancel, to: runner)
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
    let event = try readEvent(from: runner)
    expectCancelled(event)
    try runner.finish()
    var budget = RunnerStreamBudget()
    #expect(throws: RunnerProtocolError.endOfStream) {
        _ = try RunnerFrameIO.readFrame(from: runner.app, stream: .authToApp, budget: &budget)
    }
    try gateway.finish()
}

@Test func wrongCertificatePassphraseDoesNotBecomeAGatewayForm() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("runner-identity-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    let result = path.withCString { path in
        "fixture-passphrase".withCString { fake_gateway_require_identity(gateway.pointer, path, $0) }
    }
    try #require(result == 0)
    gateway.start(expectRejectedTLS: true)
    runner.start()
    try sendStart(to: runner, gateway: gateway, certificatePath: RunnerFilePath(rawValue: path), certificatePassphrase: "wrong-fixture-passphrase")
    let event = try readEvent(from: runner)
    switch consume event {
    case .failed(let code): #expect(code == .authenticationRejected)
    case .succeeded: Issue.record("wrong certificate passphrase succeeded")
    case .form: Issue.record("library-local key unlock escaped as a gateway form")
    case .diagnostic: Issue.record("unexpected diagnostic")
    }
    try runner.finish()
    try gateway.finish()
    #expect(fake_gateway_client_authenticated(gateway.pointer) == 0)
}

@Test func encodedFormOverflowIsRejectedBeforeAnyFormFrame() throws {
    let gateway = try GatewayFixture()
    let runner = try RunnerFixture()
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
    }
    try runner.finish()
    try gateway.finish()
}
