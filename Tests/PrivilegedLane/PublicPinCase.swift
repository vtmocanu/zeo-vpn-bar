#if DEBUG
import Darwin
import EngineRunnerProtocol
import Foundation
import RunnerTrust
import VPNCore
@testable import OpenConnectEngine

enum PublicPinFailure: String, Error { case optInRequired, unexpectedOutcome }

/// The real auth runner rejects a wrong pin before sending any HTTP login.
func publicPinCase(configPath: String, runner: URL) async throws {
    let config = try LiveConfiguration.load(configPath)
    guard let control = config.publicTrustControl, control.enabled else { throw PublicPinFailure.optInRequired }
    _ = try installDevelopmentRunnerIdentity(at: runner)
    let connection = try await AuthRunnerLauncher(executable: runner, verifier: RunnerVerifier.installed()).launch()
    let timeout = Task {
        do { try await Task.sleep(for: .seconds(30)) } catch { return }
        await connection.finish(killImmediately: true)
    }
    defer { timeout.cancel() }
    do {
        let request = try AuthStartRequest(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            endpoints: [VPNEndpoint(host: control.host, port: control.port)],
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!],
            clientCertificatePath: nil, loginPassword: SecretBytes(copying: [120]), certificatePassphrase: nil)
        try await connection.send(RunnerFrameCodec.encode(AuthRunnerRequest.authStart(request)))
        var rejected = false
        for _ in 0..<64 {
            let handoff = try await connection.receive()
            guard let frame = handoff.take() else { throw PublicPinFailure.unexpectedOutcome }
            var decoded: AuthRunnerEvent?
            try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
            guard let event = consume decoded else { throw PublicPinFailure.unexpectedOutcome }
            switch consume event {
            case .diagnostic: continue
            case .failed(let failure):
                guard failure == .pinMismatch else { throw PublicPinFailure.unexpectedOutcome }
                rejected = true
            default: throw PublicPinFailure.unexpectedOutcome
            }
            break
        }
        await connection.finish()
        guard rejected, connection.terminationStatus == 0 else { throw PublicPinFailure.unexpectedOutcome }
        report("public-trust-wrong-pin", "pass", "real-runner-pin-mismatch-before-http-login")
    } catch {
        await connection.finish(killImmediately: true)
        report("public-trust-wrong-pin", "fail", "expected-pin-mismatch-not-observed")
        throw error
    }
}
#endif
