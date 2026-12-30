import Darwin
import Foundation
import OpenConnectRunnerTestSupport
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine

private struct GatewayStep: Sendable {
    let xml: String
    var expected: [String] = []
    var status: Int32 = 200
    /// Answers with a redirect to this address, without a body.
    var location: String?
}

private let loginXML = """
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<auth id="main"><form method="post" action="/">
<input type="text" name="username" label="User"/>
<input type="password" name="password" label="Password"/>
</form></auth></config-auth>
"""
private let successXML = """
<config-auth client="vpn" type="complete" aggregate-auth-version="2">
<session-token>fixture-cookie</session-token><auth id="success"/>
</config-auth>
"""

/// M3's TLS gateway, with every blocking operation on one owner thread.
private final class PasswordGateway: @unchecked Sendable {
    let endpoint: VPNEndpoint
    let pin: ServerPin
    private let pointer: OpaquePointer
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var outcome: Int32?

    init(refusalLease: Bool = false) throws {
        var error: Int32 = 0
        let created = refusalLease ? fake_gateway_new_with_refusal_lease(&error) : fake_gateway_new(&error)
        pointer = try #require(created, "gateway error \(error)")
        endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        try #require(fake_gateway_ca_trusted(pointer) == 1)
    }

    deinit { fake_gateway_free(pointer) }

    func refuseConnections() throws { try #require(fake_gateway_stop_listening(pointer) == 0) }
    func monitor() throws { try #require(fake_gateway_monitor_start(pointer) == 0) }
    func finishMonitor() throws -> UInt32 {
        try #require(fake_gateway_monitor_stop(pointer) == 0)
        return fake_gateway_connections(pointer)
    }

    func serve() {
        serve(script: [GatewayStep(xml: loginXML), GatewayStep(xml: successXML, expected: ["fixture-user", "fixture-password"])])
    }

    func serve(script: [GatewayStep], rejectingTLS: Bool = false) {
        Thread {
            var result: Int32 = 0
            for step in script {
                result = fake_gateway_read_request(self.pointer)
                if rejectingTLS {
                    result = result != 0 && fake_gateway_request_bytes(self.pointer) == 0 && fake_gateway_stage(self.pointer) >= 3 ? 0 : -EINVAL
                    break
                }
                if result != 0 { break }
                for marker in step.expected {
                    if marker.withCString({ fake_gateway_request_contains(self.pointer, $0) }) != 1 { result = -EINVAL; break }
                }
                if result != 0 { break }
                if let location = step.location {
                    result = fake_gateway_cstp_response(self.pointer, 302, "Location: \(location)\r\nContent-Length: 0\r\nConnection: close\r\n")
                } else {
                    result = step.xml.withCString { fake_gateway_respond_status(self.pointer, step.status, $0) }
                }
                if result != 0 { break }
            }
            self.lock.withLock { self.outcome = result }
            self.done.signal()
        }.start()
    }

    func finish() throws {
        try #require(done.wait(timeout: .now() + 15) == .success)
        #expect(lock.withLock { outcome } == 0)
    }
}

@Suite("OpenConnect adapter: real verified runner", .serialized, .timeLimit(.minutes(1)))
struct RealRunnerGatewayTests {
    @Test func passwordAuthenticationRunsOutOfProcessAndStartsTheHelperEngine() async throws {
        let fixture = try DriverFixture.shared.get()
        let gateway = try PasswordGateway()
        let world = try await SessionWorld.make(launcher: fixture.real, endpoint: gateway.endpoint, pin: gateway.pin)
        gateway.serve()
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.tunnelUp(interfaceName: .init(rawValue: "utun256")!)) })
        #expect(await world.service.starts == 1)
        #expect(await world.service.cookieMatches)
        #expect(world.recorder.kinds.first { if case .diagnosticsUpdated = $0 { false } else { true } } == .authenticated)
        try gateway.finish()
        try await world.close()
    }

    @Test func aRealChallengeAnswerAuthenticatesAndStartsTheEngine() async throws {
        let fixture = try DriverFixture.shared.get()
        let gateway = try PasswordGateway()
        let world = try await SessionWorld.make(launcher: fixture.real, endpoint: gateway.endpoint, pin: gateway.pin)
        let challengeXML = """
        <config-auth client="vpn" type="auth-request"><auth id="_challenge"><form method="post" action="/">
        <input type="password" name="answer" label="Code"/></form></auth></config-auth>
        """
        gateway.serve(script: [GatewayStep(xml: loginXML),
            GatewayStep(xml: challengeXML, expected: ["fixture-password"]),
            GatewayStep(xml: successXML, expected: ["fixture-code"])])
        let start = Task { await world.start() }
        #expect(await eventually { world.recorder.kinds.contains { if case .authenticationChallenge = $0 { true } else { false } } })
        let form = try #require(world.recorder.kinds.compactMap { if case .authenticationChallenge(let f) = $0 { f } else { nil } }.first)
        var answer = ChallengeResponse(promptID: form.promptID)
        try answer.setText(SecretBytes(copying: Array("fixture-code".utf8)), for: form.fields[0].name)
        #expect(await world.session.submitChallengeResponse(answer) == .accepted)
        await start.value
        #expect(await world.service.starts == 1)
        #expect(await world.service.cookieMatches)
        try gateway.finish()
        try await world.close()
    }

    @Test func aConnectionRefusalUsesTheNextOrderedCandidate() async throws {
        let fixture = try DriverFixture.shared.get()
        let refused = try PasswordGateway(refusalLease: true)
        try refused.refuseConnections()
        let gateway = try PasswordGateway()
        let world = try await SessionWorld.make(launcher: fixture.real, pin: gateway.pin, endpoints: [refused.endpoint, gateway.endpoint])
        gateway.serve()
        await world.start()
        #expect(await world.service.starts == 1)
        #expect(await world.service.cookieMatches)
        try gateway.finish()
        try await world.close()
    }

    @Test func aCATrustedWrongPinIsTerminalAndNeverVisitsTheNextCandidate() async throws {
        let fixture = try DriverFixture.shared.get()
        let wrong = try PasswordGateway()
        let standby = try PasswordGateway()
        let declared = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!
        try #require(wrong.pin != declared)
        let world = try await SessionWorld.make(launcher: fixture.real, pin: declared, endpoints: [wrong.endpoint, standby.endpoint])
        wrong.serve(script: [GatewayStep(xml: loginXML)], rejectingTLS: true)
        try standby.monitor()
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(.pinMismatch)) })
        #expect(await world.service.starts == 0)
        try wrong.finish()
        #expect(try standby.finishMonitor() == 0)
        try await world.close()
    }

    /// PRD #118: a host with the approved key passes the pin check and gets
    /// the password, but no tunnel starts to a host the profile does not have.
    @Test(arguments: [false, true])
    func aRedirectWithTheApprovedKeyStartsNoTunnelToAnotherHost(afterThePassword: Bool) async throws {
        let fixture = try DriverFixture.shared.get()
        let gateway = try PasswordGateway()
        let world = try await SessionWorld.make(launcher: fixture.real, endpoint: gateway.endpoint, pin: gateway.pin)
        // The same server under a name that is not in the profile.
        let redirect = "https://localhost:\(gateway.endpoint.port)/"
        let signIn = GatewayStep(xml: successXML, expected: ["Host: localhost", "fixture-password"])
        gateway.serve(script: afterThePassword
            ? [GatewayStep(xml: loginXML), GatewayStep(xml: "", expected: ["fixture-password"], location: redirect), signIn]
            : [GatewayStep(xml: "", location: redirect), GatewayStep(xml: loginXML, expected: ["Host: localhost"]), signIn])
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(.invalidAuthResult)) })
        #expect(!world.recorder.kinds.contains(.authenticated))
        #expect(await world.service.starts == 0)
        try gateway.finish()
        try await world.close()
    }

    @Test func aPortalGatewayHostAbsentFromTheProfileIsRefusedWithoutRelaxingTheHostCheck() async throws {
        let fixture = try DriverFixture.shared.get()
        let gateway = try PasswordGateway()
        let world = try await SessionWorld.make(launcher: fixture.real, endpoint: gateway.endpoint, pin: gateway.pin,
            engineProtocol: .globalProtect, gpEntry: .portal)
        let prelogin = "<prelogin-response><username-label>Username</username-label><password-label>Password</password-label></prelogin-response>"
        let policy = """
        <policy><portal-name>Work VPN</portal-name><gateways><external><list>
        <entry name="localhost:\(gateway.endpoint.port)"><description>Gateway A</description></entry>
        </list></external></gateways></policy>
        """
        let success = "<jnlp><application-desc>" +
            ["", "fixture-gp-cookie", "fixture-persistent", "vpn.example.com", "fixture-user", "", "fixture-config", "example.com", "", "", "", "", "tunnel", "", "4100", "", "", "", "", "", ""].map { "<argument>\($0)</argument>" }.joined() + "</application-desc></jnlp>"
        let reject = "<response status=\"error\"><error>Invalid credentials</error></response>"
        gateway.serve(script: [GatewayStep(xml: prelogin, expected: ["/global-protect/prelogin.esp"]),
            GatewayStep(xml: policy, expected: ["/global-protect/getconfig.esp", "passwd=fixture-password"]),
            GatewayStep(xml: reject, expected: ["/ssl-vpn/login.esp", "passwd=fixture-password"], status: 512),
            GatewayStep(xml: prelogin, expected: ["/ssl-vpn/prelogin.esp"]),
            GatewayStep(xml: success, expected: ["/ssl-vpn/login.esp", "passwd=fixture-password"])])
        let start = Task { await world.start() }
        #expect(await eventually { world.recorder.kinds.contains { if case .authenticationChallenge = $0 { true } else { false } } })
        let form = try #require(world.recorder.kinds.compactMap { if case .authenticationChallenge(let f) = $0 { f } else { nil } }.first)
        #expect(form.formID.rawValue == "_portal")
        var selection = ChallengeResponse(promptID: form.promptID)
        try selection.setSelection(0, for: form.fields[0].name)
        #expect(await world.session.submitChallengeResponse(selection) == .accepted)
        await start.value
        #expect(await eventually { world.recorder.kinds.contains(.failed(.invalidAuthResult)) })
        #expect(!world.recorder.kinds.contains(.authenticated))
        #expect(await world.service.starts == 0)
        try gateway.finish()
        try await world.close()
    }
}
