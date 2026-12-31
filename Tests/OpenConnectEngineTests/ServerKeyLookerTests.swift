import EngineRunnerProtocol
import Foundation
import os
import OpenConnectRunnerTestSupport
import RunnerTrust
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

        /// `sendsIntermediate` makes the server's chain two certificates long.
        init(sendsIntermediate: Bool = false) throws {
            var error: Int32 = 0
            let created = fake_gateway_new(&error)
            pointer = try #require(created, "gateway error \(error)")
            endpoint = try VPNEndpoint(host: String(cString: fake_gateway_host(pointer)), port: Int(fake_gateway_port(pointer)))
            pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
            if sendsIntermediate { try #require(fake_gateway_use_intermediate(pointer) == 0) }
        }

        func root() throws -> SecCertificate {
            var der = [UInt8](repeating: 0, count: 4_096)
            let count = Int(fake_gateway_copy_ca(pointer, &der, UInt32(der.count)))
            try #require(count > 0)
            return try #require(SecCertificateCreateWithData(nil, Data(der.prefix(count)) as CFData))
        }

        deinit { fake_gateway_free(pointer) }

        /// The fixture waits 10 seconds for a connection. On a busy Mac the
        /// runner can need longer to start, so it waits up to 12 times.
        func start() {
            Thread {
                for _ in 0..<12 where fake_gateway_read_request(self.pointer) != -ETIMEDOUT { break }
                self.done.signal()
            }.start()
        }

        func applicationBytes() throws -> UInt32 {
            try #require(done.wait(timeout: .now() + 60) == .success)
            return fake_gateway_request_bytes(pointer)
        }
    }

    /// For looks that must succeed or be cancelled, also on a busy Mac. The
    /// tests of the time limit set short ones.
    private static let ample: Duration = .seconds(120)

    private static func launcher(told: @escaping @Sendable () -> Void) throws -> AuthRunnerLauncher {
        let fixture = try DriverFixture.shared.get()
        return AuthRunnerLauncher(executable: fixture.directory.appendingPathComponent("RealAuthRunner"),
                                  verifier: RunnerVerifier(identity: fixture.identity),
                                  afterInitialWrite: { told() })
    }

    private func sighting(of gateway: Gateway) async throws -> ServerKeySighting {
        gateway.start()
        let runner = try await DriverFixture.shared.get().real.launch()
        try await runner.send(try RunnerFrameCodec.encode(AuthRunnerRequest.serverKeyLook(gateway.endpoint)))
        guard let frame = try await runner.receive().take() else { throw RunnerProtocolError.endOfStream }
        var decoded: AuthRunnerEvent?
        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
        await runner.finish()
        guard case .serverKey(let sighting)? = decoded.take() else { throw RunnerProtocolError.invalidBody }
        return sighting
    }

    @Test(.timeLimit(.minutes(3)))
    func reportsAServerThatThisMacDoesNotTrust() async throws {
        let gateway = try Gateway()
        gateway.start()
        let looker = ServerKeyLooker(launcher: try DriverFixture.shared.get().real, timeLimit: Self.ample)
        let report = try await looker.look(at: gateway.endpoint).get()
        #expect(report.endpoint == gateway.endpoint)
        #expect(report.pin == gateway.pin)
        #expect(report.subject == "localhost")
        #expect(report.issuer == "Fixture CA")
        #expect(report.notBefore < .now && report.notAfter > .now)
        #expect(report.opinion == .notTrusted)
        #expect(try gateway.applicationBytes() == 0)
    }

    @Test(.timeLimit(.minutes(3)))
    func theOpinionIsAboutTheHostAndTheIssuer() async throws {
        let gateway = try Gateway(sendsIntermediate: true)
        let seen = try await sighting(of: gateway)
        try #require(seen.certificates.count == 2)
        let issuer = try gateway.root()
        func opinion(_ sighting: ServerKeySighting, host: String) throws -> ServerKeyReport.SystemOpinion? {
            ServerKeyReport(endpoint: try VPNEndpoint(host: host, port: 443), sighting: sighting, anchors: [issuer])?.opinion
        }
        #expect(try opinion(seen, host: "localhost") == .trusted)
        #expect(try opinion(seen, host: "vpn.example.com") == .notTrusted)
        #expect(ServerKeyReport(endpoint: gateway.endpoint, sighting: seen, anchors: [])?.opinion == .notTrusted)
        let withoutIssuer = try ServerKeySighting(pin: seen.pin, certificates: [seen.certificates[0]], chainOmitted: false)
        #expect(try opinion(withoutIssuer, host: "localhost") == .notTrusted)
        let leafOnly = try ServerKeySighting(pin: seen.pin, certificates: [seen.certificates[0]], chainOmitted: true)
        #expect(try opinion(leafOnly, host: "localhost") == .notChecked)
    }

    enum Certificate: CaseIterable { case sound, expired, notYetValid, otherName }

    /// The issuer is trusted in every case, so only the certificate decides. A
    /// certificate that macOS refuses is shown all the same, with its dates.
    @Test(.timeLimit(.minutes(3)), arguments: Certificate.allCases)
    func aCertificateThatIsNotValidIsShownAsNotTrusted(certificate: Certificate) async throws {
        let gateway = try Gateway()
        let day: Int64 = 86_400
        let (name, starts, ends): (String?, Int64, Int64) = switch certificate {
        case .sound: (nil, -day, day)
        case .expired: (nil, -2 * day, -day)
        case .notYetValid: (nil, day, 2 * day)
        case .otherName: ("vpn.example.com", -day, day)
        }
        try #require(fake_gateway_change_certificate(gateway.pointer, name, starts, ends) == 0)
        let issuer = SecCertificateCopyData(try gateway.root()) as Data
        let begun = Date.now
        gateway.start()
        let looker = ServerKeyLooker(launcher: try DriverFixture.shared.get().real, timeLimit: Self.ample) { endpoint, sighting in
            SecCertificateCreateWithData(nil, issuer as CFData).flatMap {
                ServerKeyReport(endpoint: endpoint, sighting: sighting, anchors: [$0])
            }
        }
        let report = try await looker.look(at: gateway.endpoint).get()
        #expect(report.opinion == (certificate == .sound ? .trusted : .notTrusted))
        #expect(report.pin == gateway.pin)
        // Within a minute: the certificate was made just before.
        #expect(abs(report.notBefore.timeIntervalSince(begun) - Double(starts)) < 60)
        #expect(abs(report.notAfter.timeIntervalSince(begun) - Double(ends)) < 60)
        #expect(try gateway.applicationBytes() == 0)
    }

    /// Nothing is added to this Mac here: the test names both lists.
    @Test(.timeLimit(.minutes(3)))
    func trustThatNeedsAnAddedIssuerIsReported() async throws {
        let gateway = try Gateway(sendsIntermediate: true)
        let seen = try await sighting(of: gateway)
        let issuer = try gateway.root()
        func report(host: String = "localhost", builtIn: [SecCertificate]?) throws -> ServerKeyReport {
            try #require(ServerKeyReport(endpoint: VPNEndpoint(host: host, port: 443), sighting: seen,
                                         anchors: [issuer], builtInAnchors: { builtIn }))
        }
        let added = try report(builtIn: [])
        #expect(added.opinion == .trusted && added.needsAddedTrust)
        let builtIn = try report(builtIn: [issuer])
        #expect(builtIn.opinion == .trusted && !builtIn.needsAddedTrust)
        let unknown = try report(builtIn: nil)
        #expect(unknown.opinion == .trusted && !unknown.needsAddedTrust)
        let otherHost = try report(host: "vpn.example.com", builtIn: [])
        #expect(otherHost.opinion == .notTrusted && !otherHost.needsAddedTrust)
        // With the real list of macOS, which does not have this issuer.
        let real = try #require(ServerKeyReport(endpoint: VPNEndpoint(host: "localhost", port: 443), sighting: seen,
                                                anchors: [issuer]))
        #expect(real.opinion == .trusted && real.needsAddedTrust)

        let end = SecCertificateCopyData(issuer) as Data
        func needs(_ whole: ServerKeyReport.Evaluation?, builtIn: [SecCertificate]?,
                   alone: ServerKeyReport.Evaluation?) -> Bool {
            ServerKeyReport.needsAddedTrust(whole, builtIn: { builtIn }, alone: { _ in alone })
        }
        let trusted = ServerKeyReport.Evaluation(isTrusted: true, end: end)
        let refused = ServerKeyReport.Evaluation(isTrusted: false, end: end)
        #expect(needs(trusted, builtIn: [], alone: refused))
        // A check that could not be made proves nothing.
        #expect(!needs(trusted, builtIn: [], alone: nil))
        #expect(!needs(trusted, builtIn: nil, alone: refused))
        #expect(!needs(nil, builtIn: [], alone: refused))
        #expect(!needs(ServerKeyReport.Evaluation(isTrusted: true, end: nil), builtIn: [], alone: refused))
        // Trusted without the added one, refused in both, or ending at a built-in one.
        #expect(!needs(trusted, builtIn: [], alone: trusted))
        #expect(!needs(refused, builtIn: [], alone: refused))
        #expect(!needs(trusted, builtIn: [issuer], alone: refused))
        // Without a trusted chain nothing more is asked of macOS.
        for whole in [nil, refused] {
            var calls = 0
            _ = ServerKeyReport.needsAddedTrust(whole, builtIn: { calls += 1; return [] },
                                                alone: { _ in calls += 1; return refused })
            #expect(calls == 0)
        }
    }

    /// What is shown must be what gets trusted, also for a trusted certificate.
    @Test(.timeLimit(.minutes(3)))
    func anotherPinOrAnUnreadableCertificateIsNoReport() async throws {
        let gateway = try Gateway(sendsIntermediate: true)
        let seen = try await sighting(of: gateway)
        try #require(seen.certificates.count == 2)
        let issuer = try gateway.root()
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

    /// Without the signature the names, dates and key are all still there.
    @Test(.timeLimit(.minutes(3)), arguments: [false, true])
    func aCertificateThatMacOSCannotReadIsNoReport(chainOmitted: Bool) async throws {
        let gateway = try Gateway()
        let seen = try await sighting(of: gateway)
        let leaf = seen.certificates[0]
        try #require(leaf[4] == 0x30 && leaf[5] == 0x82)
        let body = leaf[4..<(8 + Int(leaf[6]) << 8 + Int(leaf[7]))]
        let unsigned = [0x30, 0x82, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
        #expect(ServerCertificate(der: unsigned)?.pin == seen.pin)
        let host = try VPNEndpoint(host: "localhost", port: 443)
        let sound = try ServerKeySighting(pin: seen.pin, certificates: [leaf], chainOmitted: chainOmitted)
        #expect(ServerKeyReport(endpoint: host, sighting: sound) != nil)
        let damaged = try ServerKeySighting(pin: seen.pin, certificates: [unsigned], chainOmitted: chainOmitted)
        #expect(ServerKeyReport(endpoint: host, sighting: damaged) == nil)
    }

    /// The evaluation hangs here: nobody waits for it, and no other look
    /// starts before it has ended.
    @Test(.timeLimit(.minutes(3)))
    func theTimeLimitCoversTheOpinionOfMacOS() async throws {
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let looker = ServerKeyLooker(launcher: AuthRunnerLauncher(), timeLimit: .seconds(20)) { _, _ in
            release.wait()
            return nil
        }
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A="))
        let sighting = try ServerKeySighting(pin: pin, certificates: [[0x30]], chainOmitted: false)
        let deadline = ContinuousClock.now + .milliseconds(200)
        let endpoint = try VPNEndpoint(host: "localhost", port: 443)
        #expect(await looker.report(endpoint, sighting, until: deadline) == .failure(.timedOut))
        #expect(ContinuousClock.now >= deadline)
        #expect(await looker.look(at: endpoint) == .failure(.busy))
        release.signal()
        // This launcher has no runner, so a look that starts ends at once.
        while await looker.look(at: endpoint) == .failure(.busy) { try await Task.sleep(for: .milliseconds(5)) }
    }

    @Test(.timeLimit(.minutes(3)))
    func aRunnerThatStartsAfterTheTimeLimitIsToldNothing() async throws {
        let gateway = try Gateway()
        gateway.start()
        let told = OSAllocatedUnfairLock(initialState: false)
        let launcher = try Self.launcher { told.withLock { $0 = true } }
        #expect(await ServerKeyLooker(launcher: launcher, timeLimit: .zero).look(at: gateway.endpoint) == .failure(.timedOut))
        #expect(!told.withLock { $0 })
        #expect(try await ServerKeyLooker(launcher: launcher, timeLimit: Self.ample).look(at: gateway.endpoint).get().pin == gateway.pin)
        #expect(told.withLock { $0 })
    }

    @Test(.timeLimit(.minutes(3)))
    func aSilentServerEndsAtTheTimeLimit() async throws {
        // The gateway listens, but nothing answers the handshake.
        let gateway = try Gateway()
        let looker = ServerKeyLooker(launcher: try DriverFixture.shared.get().real, timeLimit: .milliseconds(500))
        #expect(await looker.look(at: gateway.endpoint) == .failure(.timedOut))
    }

    @Test(.timeLimit(.minutes(3)))
    func aCancelledLookEndsAndTheNextOneRuns() async throws {
        let silent = try Gateway()
        let (told, tell) = AsyncStream.makeStream(of: Void.self)
        let looker = ServerKeyLooker(launcher: try Self.launcher { tell.yield() }, timeLimit: Self.ample)
        let first = Task {
            defer { tell.finish() }
            return await looker.look(at: silent.endpoint)
        }
        var wasTold = false
        for await _ in told { wasTold = true; break }
        try #require(wasTold, "the first look ended before it told the runner anything")
        #expect(await looker.look(at: silent.endpoint) == .failure(.busy))
        first.cancel()
        #expect(await first.value == .failure(.cancelled))
        let answering = try Gateway()
        answering.start()
        #expect(try await looker.look(at: answering.endpoint).get().pin == answering.pin)
    }
}
