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
private final class GatewayFixture: @unchecked Sendable {
    let pointer: OpaquePointer
    let host: String
    let port: UInt16
    let pin: ServerPin
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var outcome: Int32?

    init() throws {
        var error: Int32 = 0
        let created = fake_gateway_new(&error)
        pointer = try #require(created, "gateway creation failed with code \(error)")
        host = String(cString: fake_gateway_host(pointer))
        port = fake_gateway_port(pointer)
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
    }

    func start(rejectPassword: Bool = false, expectRejectedPin: Bool = false) {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if expectRejectedPin {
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
    password: String = "fixture-password", pin: ServerPin? = nil
) throws {
    let start = try AuthStartRequest(
        engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
        username: VPNUsername(rawValue: "fixture-user"),
        endpoints: [VPNEndpoint(host: gateway.host, port: Int(gateway.port))],
        serverPins: [pin ?? gateway.pin], clientCertificatePath: nil,
        loginPassword: fixturePassword(password), certificatePassphrase: nil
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

@Test func wrongPinRejectsRealTLSBeforeAnyHTTPRequest() throws {
    let gateway = try GatewayFixture()
    let differentKey = try GatewayFixture()
    let runner = try RunnerFixture()
    #expect(gateway.pin != differentKey.pin)
    gateway.start(expectRejectedPin: true)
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
