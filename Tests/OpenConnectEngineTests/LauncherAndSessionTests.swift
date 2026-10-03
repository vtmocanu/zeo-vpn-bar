import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import RunnerTrust
import Testing
import VPNCore
@testable import OpenConnectEngine
@testable import VPNRuntime

@Suite("OpenConnect adapter: verified launch and first session", .serialized, .timeLimit(.minutes(1)))
struct LauncherAndSessionTests {
    private final class SpawnRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var value: pid_t?
        func record(_ pid: pid_t) { lock.withLock { value = pid } }
        var pid: pid_t? { lock.withLock { value } }
    }

    @Test func anUnrelatedDescriptorWithoutCloseOnExecDoesNotReachTheChild() async throws {
        let source = open("/dev/null", O_RDONLY)
        try #require(source >= 0)
        defer { close(source) }
        let descriptor = fcntl(source, F_DUPFD, 200)
        try #require(descriptor >= 200)
        defer { close(descriptor) }
        #expect(fcntl(descriptor, F_GETFD) & FD_CLOEXEC == 0)
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "check-fd-\(descriptor)")
        await world.start()
        #expect(await world.service.starts == 1)
        try await world.close()
    }
    @Test func scriptedSuccessReachesTheHelperAndTunnel() async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.tunnelUp(interfaceName: TunnelInterfaceName(rawValue: "utun256")!)) })
        #expect(await world.service.starts == 1)
        #expect(await world.service.cookieMatches)
        #expect(world.recorder.kinds.first == .authenticated)
        #expect(world.secrets.slots.isEmpty)
        #expect(FileManager.default.fileExists(atPath: fixture.directory.appendingPathComponent("received-auth-start").path))
        try await world.close()
        #expect(await world.service.stops == 1)
    }

    @Test func cancellingASilentRunnerKillsAndReapsWithinTheGrace() async throws {
        let fixture = try DriverFixture.shared.get()
        let connection = try await fixture.scripted.launch()
        let request = try AuthStartRequest(engineProtocol: .anyConnect, gpEntry: nil,
            authGroup: OpenConnectAuthGroup(rawValue: "never-answer"), username: nil,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!],
            clientCertificatePath: nil, loginPassword: SecretBytes(copying: [0x61]), certificatePassphrase: nil)
        let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(request))
        try await connection.send(frame)
        let read = Task { try? await connection.receive() }
        let started = ContinuousClock.now
        let cancel = try RunnerFrameCodec.encode(AuthRunnerRequest.cancel)
        try await connection.send(cancel)
        await connection.finish()
        #expect(connection.terminationStatus == SIGKILL)
        let delay = try #require(connection.killDelay)
        #expect(delay >= AuthRunnerConnection.cancellationGrace)
        #expect(delay < .seconds(30))
        let duration = started.duration(to: .now)
        #expect(duration < .seconds(30))
        var status: Int32 = 0
        #expect(waitpid(connection.processID, &status, WNOHANG) == -1)
        #expect(errno == ECHILD)
        #expect(await read.value == nil)
        // Idempotent cleanup must never signal or close a reused PID/FD.
        await connection.finish(killImmediately: true)
    }

    @Test func anIncorrectPinnedIdentityRejectsBeforeAnyFrameCanBeSent() async throws {
        let fixture = try DriverFixture.shared.get()
        let hash = RunnerCodeDirectoryHash(hex: String(repeating: "0", count: 40))!
        let wrong = try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: [.arm64: hash, .x86_64: hash])
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("rejected-runner-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("ScriptedAuthRunner")
        try FileManager.default.copyItem(at: fixture.scriptURL, to: executable)
        let spawned = SpawnRecorder()
        let launcher = AuthRunnerLauncher(executable: executable, verifier: RunnerVerifier(identity: wrong), didSpawn: { spawned.record($0) })
        await #expect(throws: AuthRunnerLaunchError.runnerUntrusted) { _ = try await launcher.launch() }
        let pid = try #require(spawned.pid)
        var status: Int32 = 0
        #expect(waitpid(pid, &status, WNOHANG) == -1)
        #expect(errno == ECHILD)
        #expect(!FileManager.default.fileExists(atPath: directory.appendingPathComponent("received-auth-start").path))
    }
}
