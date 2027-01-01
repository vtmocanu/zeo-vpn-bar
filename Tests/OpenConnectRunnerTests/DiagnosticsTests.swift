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
        var pipe: Int32 = -1
        vpn = copenconnect_new("Fixture", nil, nil, Self.progress, Unmanaged.passUnretained(self).toOpaque(), &callbacks, &pipe)
        try #require(vpn != nil)
        try #require(pipe >= 0)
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
        case .serverKey: throw RunnerProtocolError.invalidBody
        }
    }

    func expectNoFrame() {
        var ready = pollfd(fd: peer, events: Int16(POLLIN), revents: 0)
        #expect(poll(&ready, 1, 0) == 0)
        #expect(!control.protocolViolated)
    }

    deinit {
        if let vpn { copenconnect_free(vpn, callbacks) }
        close(peer); close(runner)
    }
}

private let diagnosticExitTestsHaveTSan = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__tsan_init") != nil

@Test(.disabled(if: diagnosticExitTestsHaveTSan, "exit-test children abort under ThreadSanitizer"))
func thePinnedLibraryRequiresCommandPipeSetupBeforeFree() async {
    await #expect(processExitsWith: .success) {
        let input = open("/dev/null", O_RDONLY)
        guard input >= 0, dup2(input, STDIN_FILENO) == STDIN_FILENO else { exit(1) }
        if input != STDIN_FILENO { close(input) }
        var callbacks: UnsafeMutableRawPointer?
        guard copenconnect_initialize() == 0,
              let incomplete = openconnect_vpninfo_new("Fixture", nil, nil, nil, nil, nil) else { exit(2) }
        openconnect_vpninfo_free(incomplete)
        guard fcntl(STDIN_FILENO, F_GETFD) == -1, errno == EBADF else { exit(3) }
        let reopened = open("/dev/null", O_RDONLY)
        guard reopened == STDIN_FILENO else { exit(4) }
        var command: Int32 = -1
        guard let complete = copenconnect_new("Fixture", nil, nil, nil, nil, &callbacks, &command), command >= 0 else { exit(5) }
        copenconnect_free(complete, callbacks)
        guard fcntl(STDIN_FILENO, F_GETFD) >= 0 else { exit(6) }
        exit(0)
    }
}

@Test(.disabled(if: diagnosticExitTestsHaveTSan, "exit-test children abort under ThreadSanitizer"))
func repeatedShimLifecyclesPreserveTheOwnedDescriptorZeroPipe() async {
    await #expect(processExitsWith: .success) {
        var owned: [Int32] = [-1, -1]
        guard pipe(&owned) == 0, dup2(owned[0], STDIN_FILENO) == STDIN_FILENO else { exit(1) }
        if owned[0] != STDIN_FILENO { close(owned[0]) }
        for _ in 0..<256 {
            var callbacks: UnsafeMutableRawPointer?
            var command: Int32 = -1
            guard let vpn = copenconnect_new("Fixture", nil, nil, nil, nil, &callbacks, &command), command >= 0 else { exit(2) }
            copenconnect_free(vpn, callbacks)
            guard fcntl(STDIN_FILENO, F_GETFD) >= 0 else { exit(3) }
            var byte: UInt8 = 1
            guard withUnsafePointer(to: &byte, { write(owned[1], $0, 1) }) == 1,
                  withUnsafeMutablePointer(to: &byte, { read(STDIN_FILENO, $0, 1) }) == 1 else { exit(4) }
        }
        exit(0)
    }
}

@Test func runnerSwiftUsesOnlyTheShimLibraryLifecycle() throws {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let source = root.appendingPathComponent("Sources/OpenConnectRunner")
    let files = try #require(FileManager.default.enumerator(at: source, includingPropertiesForKeys: nil)?.allObjects as? [URL])
    for file in files where file.pathExtension == "swift" {
        let text = try String(contentsOf: file, encoding: .utf8)
        #expect(!text.contains("openconnect_vpninfo_free("))
        #expect(!text.contains("openconnect_setup_cmd_pipe("))
    }
}

@Test(.disabled(if: diagnosticExitTestsHaveTSan, "exit-test children abort under ThreadSanitizer"))
func failedCommandPipeCreationDoesNotCloseDescriptorZero() async {
    await #expect(processExitsWith: .success) {
        let input = open("/dev/null", O_RDONLY)
        guard input >= 0, dup2(input, STDIN_FILENO) == STDIN_FILENO else { exit(1) }
        if input != STDIN_FILENO { close(input) }
        var callbacks: UnsafeMutableRawPointer?
        var command: Int32 = -1
        guard let warm = copenconnect_new("Fixture", nil, nil, nil, nil, &callbacks, &command) else { exit(2) }
        copenconnect_free(warm, callbacks)
        var limit = rlimit(rlim_cur: 64, rlim_max: 64)
        guard setrlimit(RLIMIT_NOFILE, &limit) == 0 else { exit(3) }
        while open("/dev/null", O_RDONLY) >= 0 {}
        guard errno == EMFILE else { exit(4) }
        guard copenconnect_new("Fixture", nil, nil, nil, nil, &callbacks, &command) == nil,
              command == -1, callbacks == nil,
              fcntl(STDIN_FILENO, F_GETFD) >= 0 else { exit(5) }
        exit(0)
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
        case .serverKey: Issue.record("unexpected server key")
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
            #expect(line.rawValue.utf8.count <= EngineDiagnosticLine.maximumBytes)
            #expect(line.rawValue.utf8.allSatisfy { (0x20...0x7e).contains($0) })
            for forbidden in markers { #expect(!line.rawValue.contains(forbidden)) }
        }
    }
    probe.expectNoFrame()
}
