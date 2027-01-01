import Darwin
import EngineRunnerProtocol
import Foundation
import LiveFixtureGateway
import OpenConnectRunnerTestSupport
import Testing
import VPNCore

/// A new certificate and key for one test, made with the system's `openssl`
/// and removed with the test.
final class ClientCertificate: Sendable {
    static let passphrase = "fixture-passphrase"
    private let folder: TemporaryStateDirectory
    /// The certificate without its key, for the gateway.
    let pem: Data
    /// The certificate with its key, encrypted, for the client.
    var bundle: String { folder.file("client.p12") }
    /// The SHA-256 of the certificate, as `openssl` computes it.
    let sha256: String

    init() throws {
        folder = try TemporaryStateDirectory()
        let key = folder.file("key.pem"), certificate = folder.file("certificate.pem")
        _ = try Self.openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                              "-subj", "/CN=client.example.com", "-keyout", key, "-out", certificate])
        _ = try Self.openssl(["pkcs12", "-export", "-inkey", key, "-in", certificate, "-certpbe", "PBE-SHA1-3DES",
                              "-keypbe", "PBE-SHA1-3DES", "-passout", "pass:" + Self.passphrase,
                              "-out", folder.file("client.p12")])
        try #require(chmod(folder.file("client.p12"), 0o600) == 0)
        pem = try Data(contentsOf: URL(fileURLWithPath: certificate))
        let line = try Self.openssl(["x509", "-in", certificate, "-noout", "-fingerprint", "-sha256"])
        let value = try #require(line.split(separator: "=").last)
        sha256 = value.filter(\.isHexDigit).lowercased()
        try #require(sha256.count == 64)
    }

    /// Puts the certificate where slot E looks for it.
    func install(in directory: TemporaryStateDirectory) throws {
        let path = directory.file("slot-e-client.pem")
        try #require(FileManager.default.createFile(atPath: path, contents: pem,
                                                    attributes: [.posixPermissions: NSNumber(value: 0o600)]))
    }

    private static func openssl(_ arguments: [String]) throws -> String {
        let process = Process(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        try #require(process.terminationStatus == 0)
        return text
    }
}

@Suite("Live fixture: the slot with a client certificate", .serialized, .offCooperativePool, .timeLimit(.minutes(2)))
struct LiveCertificateTests {
    @Test func onlySlotEAsksForACertificateAndItSharesNothing() {
        let others = LiveGatewayMain.slots + LiveSlotConfiguration.questionSlots
        #expect(others.allSatisfy { $0.clientCertificateFile == nil })
        #expect(LiveSlotConfiguration.slotE.on(port: 0).clientCertificateFile == "slot-e-client.pem")
        #expect(LiveSlotConfiguration.slotE.pushingDNS().clientCertificateFile == "slot-e-client.pem")
        let all = others + [.slotE]
        #expect(Set(all.map(\.port)).count == all.count)
        #expect(Set(all.map(\.splitInclude)).count == all.count)
        #expect(Set(all.flatMap { [$0.serverKeyFile, $0.caKeyFile] }).count == 2 * all.count)
    }

    @Test func theLinesCarryTheFingerprintAndNothingElse() {
        #expect(LiveGatewayOutput.eventLine(slot: "E", event: .certificateAccepted(sha256: "ab12"))
            == #"{"event":"certificate-accepted","sha256":"ab12","slot":"E"}"#)
        #expect(LiveGatewayOutput.eventLine(slot: "E", event: .certificateRefused)
            == #"{"event":"certificate-refused","slot":"E"}"#)
        #expect(LiveGatewayOutput.eventLine(slot: "E", event: .certificateMissing)
            == #"{"event":"certificate-missing","slot":"E"}"#)
    }

    @Test func withoutAUsableCertificateFileTheSlotDoesNotStart() throws {
        let directory = try TemporaryStateDirectory()
        let state = try LiveStateDirectory(path: directory.path)
        #expect(throws: LiveStateError.keyMaterial) {
            _ = try LiveSlotIdentity(directory: state, slot: .slotE, limits: .production)
        }
        try #require(FileManager.default.createFile(atPath: directory.file("slot-e-client.pem"), contents: Data("text".utf8),
                                                    attributes: [.posixPermissions: NSNumber(value: 0o600)]))
        #expect(throws: LiveStateError.keyMaterial) {
            _ = try LiveSlotIdentity(directory: state, slot: .slotE, limits: .production)
        }
    }

    @Test func theRightCertificateSignsInAndIsNamedForTheTunnelToo() throws {
        let certificate = try ClientCertificate()
        let harness = try LiveHarness(slot: .slotE, limits: patientLimits(), prepare: certificate.install)
        defer { harness.run.requestStop() }
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password", certificate: certificate)
        guard case .cookie(let cookie) = try auth.step() else { Issue.record("expected a session"); return }
        try auth.finish()
        let accepted = LiveGatewayEvent.certificateAccepted(sha256: certificate.sha256)
        let signIn = harness.log.events
        #expect(signIn.contains(accepted))
        #expect(signIn.filter { $0 != accepted } == [.loginAccepted])

        let tunnel = try TunnelRun(certificate: certificate)
        try tunnel.start(port: harness.port, pin: harness.server.pin, cookie: cookie, passphrase: ClientCertificate.passphrase)
        #expect(try tunnel.event() == .tlsConnected)
        guard case .up(let metadata) = try tunnel.event() else { Issue.record("expected up metadata"); return }
        #expect(metadata.ipv4?.address.rawValue == "203.0.113.49")
        try tunnel.stop()
        #expect(try tunnel.event() == .exited(.engineExited))
        try tunnel.finish()
        #expect(eventually(seconds: 5) { harness.log.events.last == .tunnelClosed })
        #expect(harness.stop() == .requested)
        #expect(Array(harness.log.events.dropFirst(signIn.count)) == [accepted, .tunnelOpen, .tunnelClosed])
    }

    @Test func anotherCertificateIsRefusedBeforeTheSignIn() throws {
        let expected = try ClientCertificate(), other = try ClientCertificate()
        #expect(expected.sha256 != other.sha256)
        let harness = try LiveHarness(slot: .slotE, limits: patientLimits(), prepare: expected.install)
        defer { harness.run.requestStop() }
        let auth = try AuthRun()
        try auth.start(port: harness.port, pin: harness.server.pin, password: "fixture-password", certificate: other)
        guard case .failed = try auth.step(mayBeUnreachable: true) else { Issue.record("another certificate signed in"); return }
        try auth.finish()
        #expect(harness.stop() == .requested)
        let events = harness.log.events
        #expect(!events.isEmpty)
        #expect(events.allSatisfy { $0 == .certificateRefused })
    }

    /// The two versions of TLS refuse at different points.
    @Test(arguments: [Int32(2), 3]) func aClientWithoutACertificateGetsNoAnswer(tlsMinor: Int32) throws {
        let certificate = try ClientCertificate()
        let harness = try LiveHarness(slot: .slotE, prepare: certificate.install)
        defer { harness.run.requestStop() }
        var error: Int32 = 0
        // With TLS 1.3 the client can finish its part before the slot refuses.
        if let client = live_gateway_client_connect_tls(harness.port, tlsMinor, 5_000, &error) {
            defer { live_gateway_client_free(client) }
            #expect(tlsMinor == 3)
            let request = Array(post(initBody).utf8)
            _ = live_gateway_client_send(client, request, request.count, 5_000)
            var answer = [UInt8](repeating: 0, count: 64)
            #expect(live_gateway_client_recv(client, &answer, answer.count, 5_000) <= 0)
        }
        #expect(eventually(seconds: 5) { !harness.log.events.isEmpty })
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.certificateMissing])
    }
}
