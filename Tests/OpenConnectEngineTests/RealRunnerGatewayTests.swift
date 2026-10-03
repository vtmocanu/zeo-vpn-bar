import Darwin
import Foundation
import OpenConnectRunnerTestSupport
import Testing
import VPNCore
@testable import OpenConnectEngine

/// Uses M3's TLS gateway with the production runner main in a verified child.
/// All blocking gateway operations run on one dedicated owner thread.
private final class PasswordGateway: @unchecked Sendable {
    let endpoint: VPNEndpoint
    let pin: ServerPin
    private let pointer: OpaquePointer
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var outcome: Int32?

    init() throws {
        var error: Int32 = 0
        let created = fake_gateway_new(&error)
        pointer = try #require(created, "gateway error \(error)")
        endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        try #require(fake_gateway_ca_trusted(pointer) == 1)
    }

    func serve() {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if result == 0 {
                let login = """
                <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
                <auth id="main"><form method="post" action="/">
                <input type="text" name="username" label="User"/>
                <input type="password" name="password" label="Password"/>
                </form></auth></config-auth>
                """
                result = login.withCString { fake_gateway_respond(self.pointer, $0) }
            }
            if result == 0 { result = fake_gateway_read_request(self.pointer) }
            if result == 0 {
                if fake_gateway_request_contains(self.pointer, "fixture-user") != 1 ||
                    fake_gateway_request_contains(self.pointer, "fixture-password") != 1 { result = -EINVAL }
            }
            if result == 0 {
                let success = """
                <config-auth client="vpn" type="complete" aggregate-auth-version="2">
                <session-token>fixture-cookie</session-token><auth id="success"/>
                </config-auth>
                """
                result = success.withCString { fake_gateway_respond(self.pointer, $0) }
            }
            self.lock.withLock { self.outcome = result }
            self.done.signal()
        }.start()
    }

    func finish() throws {
        try #require(done.wait(timeout: .now() + 15) == .success)
        let result = lock.withLock { outcome }
        defer { fake_gateway_free(pointer) }
        #expect(result == 0)
    }
}

@Suite("OpenConnect adapter: real verified runner", .timeLimit(.minutes(1)))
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
        #expect(world.recorder.kinds.first == .authenticated)
        try gateway.finish()
        try await world.close()
    }
}
