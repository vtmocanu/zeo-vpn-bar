import EngineRunnerProtocol
import Foundation
import Testing
import VPNCore

@Suite("Runner protocol: frozen constants and M1 stubs")
struct RunnerProtocolStubTests {
    @Test
    func streamCapsArePinned() {
        #expect(RunnerStream.appToAuth.maximumFrameBytes == 32_768)
        #expect(RunnerStream.authToApp.maximumFrameBytes == 32_768)
        #expect(RunnerStream.helperToTunnel.maximumFrameBytes == 16_384)
        #expect(RunnerStream.tunnelToHelper.maximumFrameBytes == 20_480)
        for stream in [RunnerStream.appToAuth, .authToApp, .helperToTunnel, .tunnelToHelper] {
            #expect(stream.maximumFrameBytes < EngineRunnerProtocolContract.maximumFrameBytes)
        }
        #expect(EngineRunnerProtocolContract.envelopeKeys == ["body", "frameVersion", "type"])
        #expect(EngineRunnerProtocolContract.lengthPrefixBytes == 4)
        #expect(EngineRunnerProtocolContract.secretChunkCharacters == 4_096)
        #expect(EngineRunnerProtocolContract.secretChunkBytes == 3_072)
        #expect(EngineRunnerProtocolContract.socketDescriptor == 3)
        #expect(EngineRunnerProtocolContract.tunnelDescriptor == 4)
        #expect(EngineRunnerProtocolContract.identityDescriptor == 5)
        #expect(AuthFailureCode.allCases.count == 8)
        #expect(TunnelExitCode.allCases.count == 8)
    }

    @Test
    func frameIOAndCodecStubsThrow() throws {
        var budget = RunnerStreamBudget()
        #expect(throws: RunnerProtocolError.malformedFrame) {
            _ = try RunnerFrameIO.readFrame(from: -1, stream: .tunnelToHelper, budget: &budget)
        }
        let body = SecretBytes(copying: [0x7B, 0x7D])
        #expect(throws: RunnerProtocolError.malformedFrame) {
            try RunnerFrameIO.writeFrame(body, to: -1, stream: .helperToTunnel)
        }
        let bytes: [UInt8] = [0x7B, 0x7D]
        try bytes.withUnsafeBytes { frame in
            #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.decodeAuthRequest(frame) }
            #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.decodeAuthEvent(frame) }
            #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.decodeTunnelCommand(frame) }
            #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.decodeTunnelEvent(frame) }
        }
        let cancel = AuthRunnerRequest.cancel
        #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.encode(cancel) }
        let stop = TunnelRunnerCommand.stop
        #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.encode(stop) }
        let failed = AuthRunnerEvent.failed(.cancelled)
        #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.encode(failed) }
        #expect(throws: RunnerProtocolError.malformedFrame) { _ = try RunnerFrameCodec.encode(TunnelRunnerEvent.tlsConnected) }
    }

    @Test
    func streamBudgetAllowsTheBurstThenRefills() throws {
        let clock = TestClock()
        var budget = RunnerStreamBudget(framesPerSecond: 32, burst: 64, now: { clock.now })
        for _ in 0..<64 { try budget.charge() }
        #expect(throws: RunnerProtocolError.limitExceeded) { try budget.charge() }
        clock.advance(.milliseconds(500))
        for _ in 0..<16 { try budget.charge() }
        #expect(throws: RunnerProtocolError.limitExceeded) { try budget.charge() }
    }

    @Test
    func secretBearingBodiesValidateTheirGrammar() throws {
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 443)
        #expect(throws: RunnerProtocolError.invalidBody) {
            _ = try AuthStartRequest(
                engineProtocol: .globalProtect, gpEntry: nil, authGroup: nil, username: nil,
                endpoints: [endpoint], serverPins: [pin], clientCertificatePath: nil,
                loginPassword: SecretBytes(copying: [1]), certificatePassphrase: nil
            )
        }
        #expect(throws: RunnerProtocolError.invalidBody) {
            _ = try AuthStartRequest(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
                endpoints: [endpoint], serverPins: [pin], clientCertificatePath: RunnerFilePath(rawValue: "/tmp/identity.p12"),
                loginPassword: SecretBytes(copying: [1]), certificatePassphrase: nil
            )
        }
        let start = try AuthStartRequest(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            endpoints: [endpoint], serverPins: [pin], clientCertificatePath: RunnerFilePath(rawValue: "/tmp/identity.p12"),
            loginPassword: SecretBytes(copying: [1]), certificatePassphrase: SecretBytes(copying: [2])
        )
        #expect(start.withCertificatePassphraseBytes { Array($0) } == [2])
        #expect(RunnerFilePath(rawValue: "relative") == nil)
        #expect(RunnerFilePath(rawValue: "/a/../b") == nil)
        #expect(RunnerFilePath(rawValue: "/a/./b") == nil)
        let url = try #require(EngineConnectURL(rawValue: "https://vpn.example.com"))
        let gateway = try #require(IPAddressLiteral(rawValue: "203.0.113.1"))
        // The auth result carries any 1...4,096-byte cookie; the wire grammar is checked later.
        let success = try AuthSuccess(connectURL: url, gatewayAddress: gateway, matchedPin: pin, cookie: SecretBytes(copying: Array("has space".utf8)))
        #expect(success.takeCookie().count == 9)
        #expect(throws: RunnerProtocolError.invalidBody) {
            _ = try AuthSuccess(connectURL: url, gatewayAddress: gateway, matchedPin: pin, cookie: SecretBytes(copying: []))
        }
        #expect(throws: RunnerProtocolError.invalidBody) {
            _ = try TunnelStartCommand(
                engineProtocol: .globalProtect, connectURL: url, gatewayAddress: gateway, serverPin: pin,
                cookie: SecretBytes(copying: [1]), certificatePassphrase: SecretBytes(copying: [2])
            )
        }
        let tunnel = try TunnelStartCommand(
            engineProtocol: .anyConnect, connectURL: url, gatewayAddress: gateway, serverPin: pin,
            cookie: SecretBytes(copying: [1]), certificatePassphrase: SecretBytes(copying: [2])
        )
        let hasIdentity = tunnel.hasClientIdentity
        #expect(hasIdentity)
    }
}

/// A settable instant for the stream budget.
private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var instant = ContinuousClock.now

    var now: ContinuousClock.Instant { lock.withLock { instant } }

    func advance(_ duration: Duration) {
        lock.withLock { instant = instant.advanced(by: duration) }
    }
}
