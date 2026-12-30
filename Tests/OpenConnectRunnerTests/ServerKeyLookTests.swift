import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
import Testing
import VPNCore
@testable import OpenConnectRunnerCore

/// A gateway that answers one connection and keeps what it saw.
private final class LookGateway: @unchecked Sendable {
    struct Seen: Equatable {
        var applicationBytes: UInt32
        /// 3 is the TLS handshake, 4 means that it was completed.
        var stage: Int32
        var clientCertificate: Bool
    }

    let pointer: OpaquePointer
    let endpoint: VPNEndpoint
    let pin: ServerPin
    private let done = DispatchSemaphore(value: 0)

    init(_ configure: (OpaquePointer) -> Int32 = { _ in 0 }) throws {
        var error: Int32 = 0
        let created = fake_gateway_new(&error)
        pointer = try #require(created, "gateway creation failed with code \(error)")
        endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        try #require(configure(pointer) >= 0)
    }

    deinit { fake_gateway_free(pointer) }

    /// The fixture waits 10 seconds for a connection. On a busy Mac that can
    /// be too short, so it waits up to five times.
    func start() {
        Thread {
            for _ in 0..<5 where fake_gateway_read_request(self.pointer) != -ETIMEDOUT { break }
            self.done.signal()
        }.start()
    }

    func seen() throws -> Seen {
        try #require(done.wait(timeout: .now() + 60) == .success)
        return Seen(applicationBytes: fake_gateway_request_bytes(pointer), stage: fake_gateway_stage(pointer),
                    clientCertificate: fake_gateway_client_certificate_seen(pointer) == 1)
    }
}

private enum LookResult: Equatable {
    case seen(ServerKeySighting)
    case failed(AuthFailureCode)
    case other

    init(_ event: consuming AuthRunnerEvent) {
        switch consume event {
        case .serverKey(let sighting): self = .seen(sighting)
        case .failed(let code): self = .failed(code)
        default: self = .other
        }
    }
}

private func sighting(_ result: LookResult) -> ServerKeySighting? {
    guard case .seen(let sighting) = result else { return nil }
    return sighting
}

@Suite("Look at a server's key")
struct ServerKeyLookTests {
    @Test(arguments: [Int32(2), 3])
    func seesTheKeyAndSendsNothing(tlsMinor: Int32) throws {
        let gateway = try LookGateway {
            fake_gateway_request_client_certificate($0)
            guard fake_gateway_use_intermediate($0) == 0 else { return -1 }
            return fake_gateway_only_tls($0, tlsMinor)
        }
        gateway.start()
        let result = LookResult(ServerKeyLook.run(gateway.endpoint))
        let seen = try #require(sighting(result), "\(result)")
        #expect(seen.pin == gateway.pin)
        #expect(seen.certificates.count == 2)
        #expect(!seen.chainOmitted)
        #expect(try gateway.seen() == .init(applicationBytes: 0, stage: 3, clientCertificate: false))
    }

    /// Even a completed handshake sends nothing, and is no result.
    @Test(arguments: [Int32(2), 3])
    func anAcceptedCertificateStillSendsNothing(tlsMinor: Int32) throws {
        let gateway = try LookGateway { fake_gateway_only_tls($0, tlsMinor) }
        gateway.start()
        let result = LookResult(ServerKeyLook.run(gateway.endpoint, acceptCertificate: true))
        #expect(result == .failed(.engineExited))
        #expect(try gateway.seen() == .init(applicationBytes: 0, stage: 4, clientCertificate: false))
    }

    /// The look and the sign-in must be shown the same of two certificates.
    @Test
    func seesTheCertificateThatTheSignInGets() throws {
        let gateway = try LookGateway { fake_gateway_add_rsa_certificate($0) }
        gateway.start()
        let seen = try #require(sighting(LookResult(ServerKeyLook.run(gateway.endpoint))))
        #expect(try gateway.seen().stage == 3)

        gateway.start()
        var pair: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        defer { close(pair[0]) }
        let password = SecretBytes(copying: Array("fixture-password".utf8))
        let request = AuthRunnerRequest.authStart(try AuthStartRequest(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            endpoints: [gateway.endpoint], serverPins: [seen.pin], clientCertificatePath: nil,
            loginPassword: password, certificatePassphrase: nil
        ))
        try RunnerFrameIO.writeFrame(try RunnerFrameCodec.encode(request), to: pair[0], stream: .appToAuth)
        let runner = pair[1]
        Thread { _ = OpenConnectRunnerMain.runAuth(on: runner); close(runner) }.start()
        // The sign-in accepted the pin only if it went on to its request.
        let signIn = try gateway.seen()
        #expect(signIn.stage == 5)
        #expect(signIn.applicationBytes > 0)
    }

    @Test
    func answersOneMessageAndExits() throws {
        let gateway = try LookGateway()
        gateway.start()
        var pair: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        defer { close(pair[0]) }
        let request = AuthRunnerRequest.serverKeyLook(gateway.endpoint)
        try RunnerFrameIO.writeFrame(try RunnerFrameCodec.encode(request), to: pair[0], stream: .appToAuth)
        #expect(OpenConnectRunnerMain.runAuth(on: pair[1]) == 0)
        close(pair[1])
        var budget = RunnerStreamBudget()
        let frame = try RunnerFrameIO.readFrame(from: pair[0], stream: .authToApp, budget: &budget)
        var decoded: AuthRunnerEvent?
        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
        guard let event = decoded.take() else { throw RunnerProtocolError.invalidBody }
        #expect(sighting(LookResult(event))?.pin == gateway.pin)
        #expect(throws: RunnerProtocolError.endOfStream) {
            _ = try RunnerFrameIO.readFrame(from: pair[0], stream: .authToApp, budget: &budget)
        }
    }

    @Test
    func aServerWithoutTLSIsNotReachable() throws {
        let gateway = try LookGateway()
        try #require(fake_gateway_monitor_start(gateway.pointer) == 0)
        #expect(LookResult(ServerKeyLook.run(gateway.endpoint)) == .failed(.gatewayUnreachable))
        #expect(LookResult(ServerKeyLook.run(gateway.endpoint, routeProbe: { _ in true })) == .failed(.gatewayUnreachable))
        #expect(fake_gateway_monitor_stop(gateway.pointer) == 0)
    }

    @Test
    func aRefusedConnectionAsksTheRouteProbe() throws {
        var error: Int32 = 0
        let created = fake_gateway_new_with_refusal_lease(&error)
        let pointer = try #require(created)
        defer { fake_gateway_free(pointer) }
        let endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
        try #require(fake_gateway_stop_listening(pointer) == 0)
        #expect(LookResult(ServerKeyLook.run(endpoint, routeProbe: { _ in false })) == .failed(.gatewayUnreachable))
        #expect(LookResult(ServerKeyLook.run(endpoint, routeProbe: { _ in true })) == .failed(.gatewayRouteUnusable))
    }

    /// The look has no way to send or read application data, and does not use
    /// the VPN library's connection.
    @Test
    func sourcesHaveNoWayToTalkToTheServer() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let look = try String(contentsOf: root.appendingPathComponent("Sources/COpenConnect/server_key_look.c"), encoding: .utf8)
        let caller = try String(contentsOf: root.appendingPathComponent("Sources/OpenConnectRunner/ServerKeyLook.swift"), encoding: .utf8)
        for word in ["gnutls_record_send", "gnutls_record_recv", "gnutls_record_cork", "early_data", "openconnect_vpninfo",
                     "openconnect_obtain", "set_x509_trust", "system_trust", "set_x509_key", "openconnect_set"] {
            #expect(!look.contains(word), "\(word)")
        }
        let calls = caller.split(whereSeparator: { !($0.isLetter || $0.isNumber || $0 == "_") })
        for word in ["write", "send", "sendto", "sendmsg", "read", "recv", "copenconnect_new", "openconnect_obtain_cookie"] {
            #expect(!calls.contains(Substring(word)), "\(word)")
        }
    }
}
