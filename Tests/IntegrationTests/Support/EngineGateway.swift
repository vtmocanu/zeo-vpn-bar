import Darwin
import Foundation
import OpenConnectRunnerTestSupport
import Testing
import VPNCore

/// TSan instruments the complete persistence scans while tunnels stay open.
/// The gateway hold outlives the test's bounded lifetime and cleanup margin;
/// finish() normally releases it immediately. Connection readiness remains
/// independently bounded by the existing 30-second test helper.
enum EngineJourneyBudget {
    static let testMinutes = 3
    static let gatewayHoldSeconds = testMinutes * 60 + 30
}

/// One TLS owner thread serves real auth, then a real CSTP tunnel. Gateway
/// fixture assertions measure submitted credentials and the tunnel cookie.
final class EngineGateway: @unchecked Sendable {
    /// A route-slice helper applies pushed includes: one documentation
    /// network, so the journeys see a pushed route appear and go.
    #if ZEOVPN_ROUTE_SLICE
    static let routeSliceInclude = "198.51.100.0/24"
    static let routeSliceHeaders = "\nX-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r"
    #else
    static let routeSliceHeaders = ""
    #endif

    let endpoint: VPNEndpoint
    let pin: ServerPin
    private let pointer: OpaquePointer
    private let release = DispatchSemaphore(value: 0)
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var result: Int32?
    private var passwordObserved = false
    private var cookieObserved = false
    private var answerObserved = false
    private var certificateRequests = 0
    private var started = false
    private var finished = false
    var sawPassword: Bool { lock.withLock { passwordObserved } }
    var sawCookie: Bool { lock.withLock { cookieObserved } }
    var sawAnswer: Bool { lock.withLock { answerObserved } }
    var clientCertificateRequests: Int { lock.withLock { certificateRequests } }

    static let password = "sentinel-m9-login-6aa37"
    static let cookie = "sentinel-m9-cookie-081fe"
    static let passphrase = "sentinel-m9-passphrase-204ca"
    static let answer = "sentinel-m9-answer-42dea"
    let loginSecret: String
    let cookieSecret: String
    let answerSecret: String
    let certificateSecret: String
    enum ProfileFixture { case a, b }

    enum Scenario { case password, globalProtectChallenge, holdPassword, wrongPin }

    init(rsa: Bool = false, refusalLease: Bool = false, profile: ProfileFixture = .a) throws {
        loginSecret = profile == .a ? Self.password : "sentinel-m9-login-71b92"
        cookieSecret = profile == .a ? Self.cookie : "sentinel-m9-cookie-992ac"
        answerSecret = profile == .a ? Self.answer : "sentinel-m9-answer-339ac"
        certificateSecret = profile == .a ? Self.passphrase : "sentinel-m9-passphrase-761b3"
        var error: Int32 = 0
        let created = refusalLease ? fake_gateway_new_with_refusal_lease(&error)
            : (rsa ? fake_gateway_new_rsa(&error) : fake_gateway_new(&error))
        pointer = try #require(created, "TLS fixture construction failed")
        endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        try #require(fake_gateway_ca_trusted(pointer) == 1)
    }
    deinit { fake_gateway_free(pointer) }

    func identity(at path: URL, legacy: Bool = true) throws {
        let code = path.path.withCString { location in
            certificateSecret.withCString { secret in
                legacy ? fake_gateway_require_legacy_identity(pointer, location, secret)
                    : fake_gateway_require_identity(pointer, location, secret)
            }
        }
        try #require(code == 0, "Encrypted fixture export failed")
    }
    func refuseConnections() throws { try #require(fake_gateway_stop_listening(pointer) == 0) }
    func monitor() throws { try #require(fake_gateway_monitor_start(pointer) == 0) }
    func finishMonitor() throws -> UInt32 {
        try #require(fake_gateway_monitor_stop(pointer) == 0)
        return fake_gateway_connections(pointer)
    }

    /// The certificate of this gateway's own issuer, which no Mac trusts.
    func issuer() throws -> Data {
        var der = [UInt8](repeating: 0, count: 4_096)
        let count = Int(fake_gateway_copy_ca(pointer, &der, UInt32(der.count)))
        try #require(count > 0)
        return Data(der.prefix(count))
    }

    /// Serves one connection that must end in the TLS handshake: a look at the
    /// key, or a sign-in that refuses it. The result waits for its end, which
    /// must come before anything else uses this gateway.
    func expectNoRequest() -> () throws -> Void {
        final class Outcome: @unchecked Sendable {
            let done = DispatchSemaphore(value: 0)
            var isClean = false
        }
        let outcome = Outcome()
        Thread {
            var code: Int32 = 0
            // The fixture waits 10 seconds for a connection; a busy Mac can need more.
            for _ in 0..<6 {
                code = fake_gateway_read_request(self.pointer)
                if code != -ETIMEDOUT { break }
            }
            outcome.isClean = code < 0 && fake_gateway_stage(self.pointer) >= 3 && fake_gateway_request_bytes(self.pointer) == 0
            fake_gateway_close_connection(self.pointer)
            outcome.done.signal()
        }.start()
        return {
            try #require(outcome.done.wait(timeout: .now() + 15) == .success, "the connection did not end")
            #expect(outcome.isClean, "the gateway got a request, or no connection")
        }
    }

    private func read(expected: [String] = []) -> Int32 {
        let code = fake_gateway_read_request(pointer)
        guard code == 0 else { return code }
        for marker in expected {
            if marker.withCString({ fake_gateway_request_contains(pointer, $0) }) != 1 { return -EINVAL }
        }
        let password = loginSecret.withCString { fake_gateway_request_contains(pointer, $0) == 1 }
        let cookie = cookieSecret.withCString { fake_gateway_request_contains(pointer, $0) == 1 }
        let answer = answerSecret.withCString { fake_gateway_request_contains(pointer, $0) == 1 }
        let certificate = fake_gateway_client_authenticated(pointer) == 1
        lock.withLock {
            passwordObserved = passwordObserved || password
            cookieObserved = cookieObserved || cookie
            answerObserved = answerObserved || answer
            if certificate { certificateRequests += 1 }
        }
        return 0
    }

    func start(_ scenario: Scenario = .password, tunnelStatus: Int32 = 200, address: String = "192.0.2.10") {
        lock.withLock { started = true }
        Thread {
            let login = """
            <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
            <auth id="main"><form method="post" action="/">
            <input type="text" name="username" label="User"/>
            <input type="password" name="password" label="Password"/>
            </form></auth></config-auth>
            """
            let success = """
            <config-auth client="vpn" type="complete" aggregate-auth-version="2">
            <session-token>\(self.cookieSecret)</session-token><auth id="success"/></config-auth>
            """
            var code: Int32 = 0
            if scenario == .wrongPin {
                code = fake_gateway_read_request(self.pointer)
                code = code < 0 && fake_gateway_request_bytes(self.pointer) == 0 && fake_gateway_stage(self.pointer) >= 3 ? 0 : -EINVAL
            } else if scenario == .globalProtectChallenge {
                let prelogin = "<prelogin-response><username-label>Username</username-label><password-label>Password</password-label></prelogin-response>"
                let challenge = "<challenge><user>fixture-user</user><inputstr>opaque-challenge</inputstr><respmsg>Second factor \(self.loginSecret)</respmsg></challenge>"
                let complete = "<jnlp><application-desc>" +
                    ["", self.cookieSecret, "fixture-persistent", "vpn.example.com", "fixture-user", "", "fixture-config", "example.com", "", "", "", "", "tunnel", "", "4100", "", "", "", "", "", ""].map { "<argument>\($0)</argument>" }.joined() + "</application-desc></jnlp>"
                let steps = [(["/ssl-vpn/prelogin.esp"], prelogin),
                             (["passwd=\(self.loginSecret)"], challenge),
                             (["passwd=\(self.answerSecret)", "inputStr=opaque-challenge"], complete),
                             ([self.cookieSecret, "/ssl-vpn/getconfig.esp"], "<response><ip-address>\(address)</ip-address><netmask>255.255.255.0</netmask><mtu>1400</mtu><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url><dns><member>192.0.2.53</member></dns></response>"),
                             ([self.cookieSecret, "/ssl-vpn/hipreportcheck.esp"], "<response><hip-report-needed>no</hip-report-needed></response>")]
                for (expected, xml) in steps where code == 0 {
                    code = self.read(expected: expected)
                    if code == 0 { code = xml.withCString { fake_gateway_respond(self.pointer, $0) } }
                }
                if code == 0 { code = self.read(expected: ["GET /ssl-tunnel-connect.sslvpn?"]) }
                if code == 0 { code = fake_gateway_gp_tunnel_response(self.pointer) }
            } else {
                code = self.read()
                if code == 0 { code = login.withCString { fake_gateway_respond(self.pointer, $0) } }
                if code == 0 { code = self.read(expected: [self.loginSecret]) }
                if scenario == .holdPassword {
                    if code == 0 && self.release.wait(timeout: .now() + .seconds(EngineJourneyBudget.gatewayHoldSeconds)) != .success { code = -ETIMEDOUT }
                } else {
                    if code == 0 { code = success.withCString { fake_gateway_respond(self.pointer, $0) } }
                    if code == 0 { code = self.read(expected: [self.cookieSecret, "CONNECT /CSCOSSLC/tunnel"]) }
                }
            }
            let headers = """
            X-CSTP-Version: 1\r
            X-CSTP-Address: \(address)\r
            X-CSTP-Netmask: 255.255.255.0\r
            X-CSTP-MTU: 1400\r
            X-CSTP-Keepalive: 60\r
            X-CSTP-DPD: 60\r
            X-CSTP-DNS: 192.0.2.53\r
            X-CSTP-Default-Domain: example.com\r\(Self.routeSliceHeaders)

            """
            if scenario == .password && code == 0 { code = headers.withCString { fake_gateway_cstp_response(self.pointer, tunnelStatus, $0) } }
            if (scenario == .password || scenario == .globalProtectChallenge) && code == 0
                && self.release.wait(timeout: .now() + .seconds(EngineJourneyBudget.gatewayHoldSeconds)) != .success { code = -ETIMEDOUT }
            fake_gateway_close_connection(self.pointer)
            self.lock.withLock { self.result = code }
            self.done.signal()
        }.start()
    }

    func finish() throws {
        guard lock.withLock({ started && !finished }) else { return }
        release.signal()
        try #require(done.wait(timeout: .now() + 15) == .success, "TLS owner thread did not finish")
        lock.withLock { finished = true }
        #expect(lock.withLock { result } == 0)
    }
}
