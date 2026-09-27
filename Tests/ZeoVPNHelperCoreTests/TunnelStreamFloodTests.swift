import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The hard frame budget on the tunnel-to-helper stream, over a real socket
// pair with the real frame I/O and codec, and an injected clock that never
// advances: 64 frames fit the burst and the 65th trips it (M1 brief A4 item
// 4 as corrected in A1).

/// Real socket-pair channels whose runner ends the test keeps a duplicate of,
/// so it can write frames as the runner would.
private final class RecordingSocketChannels: TunnelChannelFactory, @unchecked Sendable {
    private let lock = NSLock()
    private let inner: SocketTunnelChannels
    private var ends: [Int32] = []

    init(now: @escaping @Sendable () -> ContinuousClock.Instant) {
        inner = SocketTunnelChannels(now: now)
    }

    var runnerEnds: [Int32] { lock.withLock { ends } }

    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32) {
        let made = try inner.makeChannel()
        let copy = dup(made.runnerDescriptor)
        lock.withLock { ends.append(copy) }
        return made
    }

    deinit {
        for end in ends { close(end) }
    }
}

private func writeDiagnostics(_ count: Int, to descriptor: Int32) throws {
    for index in 0..<count {
        let body = try RunnerFrameCodec.encode(TunnelRunnerEvent.diagnostic(EngineDiagnosticLine(rawValue: "line \(index)")!))
        try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .tunnelToHelper)
    }
}

@Suite("Helper: tunnel stream flood")
struct TunnelStreamFloodTests {
    /// The channel keeps one budget for the stream's lifetime: 64 reads
    /// pass and the 65th is `limitExceeded`, however the reads are spread.
    @Test
    func theSixtyFifthFrameWithoutAClockAdvanceTripsTheBudget() throws {
        let clock = TestClock()
        let (channel, runner) = try SocketTunnelChannels(now: { clock.now }).makeChannel()
        defer {
            channel.close()
            close(runner)
        }
        try writeDiagnostics(65, to: runner)
        for index in 0..<64 {
            #expect(try channel.nextEvent() == .diagnostic(EngineDiagnosticLine(rawValue: "line \(index)")!))
        }
        #expect(throws: RunnerProtocolError.limitExceeded) { try channel.nextEvent() }
    }

    /// Control: with the clock advancing, the same 65 frames all pass.
    @Test
    func sixtyFiveFramesOverTimeAllPass() throws {
        let clock = TestClock()
        let (channel, runner) = try SocketTunnelChannels(now: { clock.now }).makeChannel()
        defer {
            channel.close()
            close(runner)
        }
        try writeDiagnostics(65, to: runner)
        for index in 0..<65 {
            clock.advance(by: .milliseconds(100))
            #expect(try channel.nextEvent() == .diagnostic(EngineDiagnosticLine(rawValue: "line \(index)")!))
        }
    }

    /// End to end through the supervisor: the runner floods its stream with
    /// 65 frames and no clock advance, and the engine ends with
    /// `engineCrashed`.
    @Test(.timeLimit(.minutes(1)))
    func aFloodedStreamEndsTheEngineWithEngineCrashed() async throws {
        let clock = TestClock()
        let sandbox = try LeaseStoreSandbox()
        let harness = EngineHarness()
        let channels = RecordingSocketChannels(now: { clock.now })
        // Only the stream's budget sees the frozen clock; the supervisor's own
        // waits keep real time, so the teardown after the violation ends.
        var environment = harness.environment()
        environment.channels = channels
        let coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: environment
        )
        let lease = try createLease(coordinator, profileA, operationID(1))
        let supervisor = coordinator.engineSupervisor
        guard case .success = supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)), connection: EngineConnectionToken()) else {
            Issue.record("start refused")
            return
        }
        #expect(await eventually(timeout: .seconds(50)) { channels.runnerEnds.count == 1 })
        let runner = try #require(channels.runnerEnds.first)
        try writeDiagnostics(65, to: runner)

        func status() -> EngineStatusResult? {
            lease.capabilityBytes.withUnsafeBytes {
                if case .success(let status) = supervisor.status(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), capability: $0) {
                    return status
                }
                return nil
            }
        }
        #expect(await eventually(timeout: .seconds(50)) { status()?.engineState == .exited })
        #expect(status()?.exitReason == .engineCrashed)
    }
}
