import COpenConnect
import Darwin
import EngineRunnerProtocol
import Foundation
@testable import OpenConnectRunnerCore
import OpenConnectRunnerTestSupport
import Testing
import VPNCore

private final class DiagnosticClock: @unchecked Sendable {
    private let lock = NSLock()
    private var instant = ContinuousClock.now
    func read() -> ContinuousClock.Instant {
        lock.lock(); defer { lock.unlock() }
        return instant
    }
    func advance(_ duration: Duration) {
        lock.lock(); defer { lock.unlock() }
        instant = instant.advanced(by: duration)
    }
}

private func diagnosticSecret(_ marker: String) throws -> RunnerSecretCell {
    var builder = try SecretBytesBuilder(capacity: marker.utf8.count)
    for byte in marker.utf8 { try builder.append(byte) }
    let bytes = builder.finish()
    return try bytes.withUnsafeBytes { try RunnerSecretCell(copying: $0) }
}

private final class DiagnosticProbe {
    let peer: Int32
    let runner: Int32
    let stream: RunnerStream
    let control: AuthControl
    private var vpn: OpaquePointer?
    private var callbacks: UnsafeMutableRawPointer?
    private var budget = RunnerStreamBudget()
    private(set) var forwardedClasses = 0

    init(auth: Bool, clock: DiagnosticClock) throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        peer = pair[0]; runner = pair[1]
        stream = auth ? .authToApp : .tunnelToHelper
        var secrets: RunnerSecretHandoff?
        if auth {
            var builder = try SecretBytesBuilder(capacity: 1)
            try builder.append(UInt8(ascii: "p"))
            let request = try AuthStartRequest(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
                username: VPNUsername(rawValue: "fixture-user"),
                endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
                serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!],
                clientCertificatePath: nil, loginPassword: builder.finish(), certificatePassphrase: nil
            )
            secrets = RunnerSecretHandoff(request)
        }
        control = try AuthControl(descriptor: runner, secrets: secrets, diagnosticClock: { clock.read() })
        vpn = copenconnect_new("Fixture", nil, nil, Self.progress, Unmanaged.passUnretained(self).toOpaque(), &callbacks)
        try #require(vpn != nil)
    }

    private static let progress: copenconnect_progress_class_vfn = { opaque, code in
        guard let original = copenconnect_callback_context(opaque) else { return }
        let probe = Unmanaged<DiagnosticProbe>.fromOpaque(original).takeUnretainedValue()
        probe.forwardedClasses += 1
        probe.control.diagnostic(code)
    }

    func emit(_ code: Int32, secret: RunnerSecretCell) throws {
        let emitted = secret.bytes.withCStringBytes { fake_gateway_emit_progress(callbacks, code, $0) }
        try #require(emitted != nil)
    }

    func frame() throws -> SecretBytes {
        try RunnerFrameIO.readFrame(from: peer, stream: stream, budget: &budget)
    }

    func line() throws -> EngineDiagnosticLine {
        let frame = try frame()
        if stream == .tunnelToHelper {
            let event = try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) }
            guard case .diagnostic(let line) = event else { throw RunnerProtocolError.invalidBody }
            return line
        }
        var decoded: AuthRunnerEvent?
        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
        let event = decoded.take()!
        switch consume event {
        case .diagnostic(let line): return line
        case .form: throw RunnerProtocolError.invalidBody
        case .failed: throw RunnerProtocolError.invalidBody
        case .succeeded: throw RunnerProtocolError.invalidBody
        }
    }

    func expectNoFrame() {
        var ready = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        #expect(poll(&ready, 1, 0) == 0)
        #expect(!control.protocolViolated)
    }

    deinit {
        if let vpn { openconnect_vpninfo_free(vpn) }
        copenconnect_free_callbacks(callbacks)
        close(peer); close(runner)
    }
}

@Test(arguments: [false, true]) func diagnosticsDropBeforeWritingAtEightPerSecondAndBurstSixteen(auth: Bool) throws {
    let clock = DiagnosticClock()
    let probe = try DiagnosticProbe(auth: auth, clock: clock)
    let secret = try diagnosticSecret("PASSWORD_SENTINEL")
    for _ in 0..<512 { try probe.emit(0, secret: secret) }
    #expect(probe.forwardedClasses == 0)
    probe.expectNoFrame()
    for _ in 0..<128 { try probe.emit(2, secret: secret) }
    for _ in 0..<16 { #expect(try probe.line().rawValue == "TLS transport failed") }
    probe.expectNoFrame()
    clock.advance(.seconds(1))
    for _ in 0..<128 { try probe.emit(2, secret: secret) }
    for _ in 0..<8 { #expect(try probe.line().rawValue == "TLS transport failed") }
    probe.expectNoFrame()
    if auth {
        try probe.control.send(AuthRunnerEvent.failed(.cancelled))
        let frame = try probe.frame()
        var decoded: AuthRunnerEvent?
        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
        let event = decoded.take()!
        switch consume event {
        case .failed(let code): #expect(code == .cancelled)
        case .diagnostic: Issue.record("typed terminal was throttled")
        case .form: Issue.record("unexpected form")
        case .succeeded: Issue.record("unexpected success")
        }
    } else {
        for event in [TunnelRunnerEvent.tlsConnected, .reconnecting, .exited(.engineExited)] {
            try probe.control.send(event)
            let frame = try probe.frame()
            #expect(try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) } == event)
        }
    }
    probe.expectNoFrame()
}

@Test(arguments: [false, true]) func everyHeldSecretIsAbsentFromRealVariadicDiagnostics(auth: Bool) throws {
    let markers = [
        "PASSWORD_SENTINEL", "PASSPHRASE_SENTINEL", "COOKIE_SENTINEL",
        "ANSWER_SENTINEL", "HIDDEN_SENTINEL", "USERNAME_SENTINEL", "CERTIFICATE_DATA_SENTINEL",
        "COOKIE_SENTINEL" + String(repeating: "c", count: 3_000),
    ]
    let expected = ["connection failed", "TLS transport failed", "SAML sign-in required", "reconnecting", "tunnel address changed", "session rejected"]
    let clock = DiagnosticClock()
    let probe = try DiagnosticProbe(auth: auth, clock: clock)
    for marker in markers {
        let secret = try diagnosticSecret(marker)
        for code in 1...6 {
            clock.advance(.seconds(1))
            try probe.emit(Int32(code), secret: secret)
            let line = try probe.line()
            #expect(line.rawValue == expected[code - 1])
            #expect(line.rawValue.utf8.count <= 256)
            #expect(line.rawValue.utf8.allSatisfy { (0x20...0x7e).contains($0) })
            for forbidden in markers { #expect(!line.rawValue.contains(forbidden)) }
        }
    }
    probe.expectNoFrame()
}
