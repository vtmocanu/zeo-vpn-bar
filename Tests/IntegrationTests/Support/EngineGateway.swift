import Darwin
import Foundation
import OpenConnectRunnerTestSupport
import Testing
import VPNCore

/// One TLS owner thread serves real auth, then a real CSTP tunnel. Gateway
/// fixture assertions measure submitted credentials and the tunnel cookie.
final class EngineGateway: @unchecked Sendable {
    let endpoint: VPNEndpoint
    let pin: ServerPin
    private let pointer: OpaquePointer
    private let release = DispatchSemaphore(value: 0)
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var result: Int32?
    private var passwordObserved = false
    private var cookieObserved = false
    var sawPassword: Bool { lock.withLock { passwordObserved } }
    var sawCookie: Bool { lock.withLock { cookieObserved } }

    static let password = "sentinel-m9-login-6aa37"
    static let cookie = "sentinel-m9-cookie-081fe"

    init() throws {
        var error: Int32 = 0
        pointer = try #require(fake_gateway_new(&error), "TLS fixture construction failed")
        endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        try #require(fake_gateway_ca_trusted(pointer) == 1)
    }
    deinit { fake_gateway_free(pointer) }

    func start() {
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
            <session-token>\(Self.cookie)</session-token><auth id="success"/></config-auth>
            """
            var code = fake_gateway_read_request(self.pointer)
            if code == 0 { code = login.withCString { fake_gateway_respond(self.pointer, $0) } }
            if code == 0 { code = fake_gateway_read_request(self.pointer) }
            if code == 0 {
                let saw = Self.password.withCString { fake_gateway_request_contains(self.pointer, $0) == 1 }
                self.lock.withLock { self.passwordObserved = saw }
                if !saw { code = -EINVAL }
            }
            if code == 0 { code = success.withCString { fake_gateway_respond(self.pointer, $0) } }
            if code == 0 { code = fake_gateway_read_request(self.pointer) }
            if code == 0 {
                let saw = Self.cookie.withCString { fake_gateway_request_contains(self.pointer, $0) == 1 }
                self.lock.withLock { self.cookieObserved = saw }
                if !saw || fake_gateway_request_contains(self.pointer, "CONNECT /CSCOSSLC/tunnel") != 1 { code = -EINVAL }
            }
            let headers = """
            X-CSTP-Version: 1\r
            X-CSTP-Address: 192.0.2.10\r
            X-CSTP-Netmask: 255.255.255.0\r
            X-CSTP-MTU: 1400\r
            X-CSTP-Keepalive: 60\r
            X-CSTP-DPD: 60\r
            X-CSTP-DNS: 192.0.2.53\r
            X-CSTP-Default-Domain: example.com\r

            """
            if code == 0 { code = headers.withCString { fake_gateway_cstp_response(self.pointer, 200, $0) } }
            if code == 0 && self.release.wait(timeout: .now() + 40) != .success { code = -ETIMEDOUT }
            fake_gateway_close_connection(self.pointer)
            self.lock.withLock { self.result = code }
            self.done.signal()
        }.start()
    }

    func finish() throws {
        release.signal()
        try #require(done.wait(timeout: .now() + 15) == .success, "TLS owner thread did not finish")
        #expect(lock.withLock { result } == 0)
    }
}
