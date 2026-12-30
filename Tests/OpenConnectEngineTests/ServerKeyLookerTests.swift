import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
import Security
import Testing
import VPNCore
@testable import OpenConnectEngine

/// The real runner against a TLS gateway whose issuer is made for the test.
@Suite("Server key: the app's part of a look")
struct ServerKeyLookerTests {
    private final class Gateway: @unchecked Sendable {
        let pointer: OpaquePointer
        let endpoint: VPNEndpoint
        let pin: ServerPin
        private let done = DispatchSemaphore(value: 0)

        init() throws {
            var error: Int32 = 0
            pointer = try #require(fake_gateway_new(&error), "gateway error \(error)")
            endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
            pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
        }

        deinit { fake_gateway_free(pointer) }

        func start() {
            Thread {
                _ = fake_gateway_read_request(self.pointer)
                self.done.signal()
            }.start()
        }

        func applicationBytes() throws -> UInt32 {
            try #require(done.wait(timeout: .now() + 15) == .success)
            return fake_gateway_request_bytes(pointer)
        }
    }

    private func sighting(of gateway: Gateway) async throws -> ServerKeySighting {
        gateway.start()
        let runner = try await DriverFixture.shared.get().real.launch()
        try await runner.send(try RunnerFrameCodec.encode(AuthRunnerRequest.serverKeyLook(gateway.endpoint)))
        let frame = try #require(try await runner.receive().take())
        var decoded: AuthRunnerEvent?
        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
        await runner.finish()
        guard case .serverKey(let sighting)? = decoded.take() else { throw RunnerProtocolError.invalidBody }
        return sighting
    }

    @Test(.timeLimit(.minutes(1)))
    func reportsAServerThatThisMacDoesNotTrust() async throws {
        let gateway = try Gateway()
        gateway.start()
        let looker = ServerKeyLooker(launcher: try DriverFixture.shared.get().real, timeLimit: .seconds(20))
        let report = try await looker.look(at: gateway.endpoint).get()
        #expect(report.endpoint == gateway.endpoint)
        #expect(report.pin == gateway.pin)
        #expect(report.subject == "localhost")
        #expect(report.issuer == "Fixture CA")
        #expect(report.notBefore < .now && report.notAfter > .now)
        #expect(report.opinion == .notTrusted)
        #expect(try gateway.applicationBytes() == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func theOpinionIsAboutTheHostAndTheIssuer() async throws {
        let gateway = try Gateway()
        let seen = try await sighting(of: gateway)
        let issuer = try #require(SecCertificateCreateWithData(nil, Data(try #require(seen.certificates.last)) as CFData))
        func opinion(_ sighting: ServerKeySighting, host: String) throws -> ServerKeyReport.SystemOpinion? {
            ServerKeyReport(endpoint: try VPNEndpoint(host: host, port: 443), sighting: sighting, anchors: [issuer])?.opinion
        }
        #expect(try opinion(seen, host: "localhost") == .trusted)
        #expect(try opinion(seen, host: "vpn.example.com") == .notTrusted)
        #expect(ServerKeyReport(endpoint: gateway.endpoint, sighting: seen, anchors: [])?.opinion == .notTrusted)
        let leafOnly = try ServerKeySighting(pin: seen.pin, certificates: [seen.certificates[0]], chainOmitted: true)
        #expect(try opinion(leafOnly, host: "localhost") == .notChecked)
    }

    /// What is shown must be what gets trusted, also for a trusted certificate.
    @Test(.timeLimit(.minutes(1)))
    func anotherPinOrAnUnreadableCertificateIsNoReport() async throws {
        let gateway = try Gateway()
        let seen = try await sighting(of: gateway)
        let issuer = try #require(SecCertificateCreateWithData(nil, Data(seen.certificates[1]) as CFData))
        let host = try VPNEndpoint(host: "localhost", port: 443)
        let otherPin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A="))
        let wrongPin = try ServerKeySighting(pin: otherPin, certificates: seen.certificates, chainOmitted: false)
        #expect(ServerKeyReport(endpoint: host, sighting: wrongPin, anchors: [issuer]) == nil)
        let swapped = try ServerKeySighting(pin: seen.pin, certificates: seen.certificates.reversed(), chainOmitted: false)
        #expect(ServerKeyReport(endpoint: host, sighting: swapped, anchors: [issuer]) == nil)
        let leaf = seen.certificates[0]
        for damaged in [Array(leaf.dropLast()), leaf + [0], [0x30, 0x80, 0, 0], [0x30], [UInt8](repeating: 0xFF, count: 64)] {
            #expect(ServerCertificate(der: damaged) == nil)
        }
        for end in stride(from: 0, to: leaf.count, by: 7) { #expect(ServerCertificate(der: Array(leaf[..<end])) == nil) }
    }

    @Test(.timeLimit(.minutes(1)))
    func aSilentServerEndsAtTheTimeLimit() async throws {
        // The gateway listens, but nothing answers the handshake.
        let gateway = try Gateway()
        let looker = ServerKeyLooker(launcher: try DriverFixture.shared.get().real, timeLimit: .milliseconds(500))
        #expect(await looker.look(at: gateway.endpoint) == .failure(.timedOut))
    }

    @Test(.timeLimit(.minutes(1)))
    func aCancelledLookEndsAndTheNextOneRuns() async throws {
        let silent = try Gateway()
        let looker = ServerKeyLooker(launcher: try DriverFixture.shared.get().real, timeLimit: .seconds(20))
        let first = Task { await looker.look(at: silent.endpoint) }
        try await Task.sleep(for: .milliseconds(300))
        #expect(await looker.look(at: silent.endpoint) == .failure(.busy))
        first.cancel()
        #expect(await first.value == .failure(.cancelled))
        let answering = try Gateway()
        answering.start()
        #expect(try await looker.look(at: answering.endpoint).get().pin == answering.pin)
    }
}
