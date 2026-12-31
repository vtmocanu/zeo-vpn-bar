import Darwin
import EngineRunnerProtocol
import Foundation
@testable import OpenConnectRunnerCore
import Testing

private final class WatcherReadSignal: @unchecked Sendable {
    let entered = DispatchSemaphore(value: 0)
    func record(_ label: String) { if label == "watcher.readFrame.enter" { entered.signal() } }
}

private final class WatcherFixture {
    let peer: Int32
    let socket: Int32
    let control: AuthControl
    let signal = WatcherReadSignal()
    init() throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        peer = pair[0]; socket = pair[1]
        let signal = signal
        control = try AuthControl(descriptor: socket, trace: { signal.record($0) })
        control.start(budget: RunnerStreamBudget())
    }
    func stop() throws {
        let frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.stop)
        try RunnerFrameIO.writeFrame(frame, to: peer, stream: .helperToTunnel)
    }
    deinit { control.finish(); close(peer); close(socket) }
}

@Test func anIdleWatcherOutlivesItsPartialFrameTimeoutAndStillAcceptsStop() throws {
    let fixture = try WatcherFixture()
    defer { withExtendedLifetime(fixture) {} }
    usleep(6_000_000)
    #expect(!fixture.control.isCancelled)
    #expect(!fixture.control.protocolViolated)
    try fixture.stop()
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while !fixture.control.isCancelled && ContinuousClock.now < deadline { usleep(1_000) }
    #expect(fixture.control.isCancelled)
    #expect(!fixture.control.protocolViolated)
}

@Test(arguments: [false, true]) func aStalledPartialFrameTakesTheCrashPath(prefixOnly: Bool) throws {
    let fixture = try WatcherFixture()
    defer { withExtendedLifetime(fixture) {} }
    var length = UInt32(100).bigEndian
    let bytes = prefixOnly ? 1 : 4
    try #require(withUnsafeBytes(of: &length) { write(fixture.peer, $0.baseAddress, bytes) } == bytes)
    try #require(fixture.signal.entered.wait(timeout: .now() + 2) == .success)
    let deadline = ContinuousClock.now.advanced(by: .seconds(7))
    while !fixture.control.protocolViolated && ContinuousClock.now < deadline { usleep(1_000) }
    #expect(fixture.control.protocolViolated)
    #expect(fixture.control.isCancelled)
}

@Test(arguments: [false, true]) func finishDuringAPartialFrameReturnsWithoutChangingTheTerminalDecision(prefixOnly: Bool) throws {
    let fixture = try WatcherFixture()
    defer { withExtendedLifetime(fixture) {} }
    var length = UInt32(100).bigEndian
    let bytes = prefixOnly ? 1 : 4
    try #require(withUnsafeBytes(of: &length) { write(fixture.peer, $0.baseAddress, bytes) } == bytes)
    try #require(fixture.signal.entered.wait(timeout: .now() + 2) == .success)
    let started = ContinuousClock.now
    fixture.control.finish()
    #expect(started.duration(to: .now) < .seconds(6))
    #expect(!fixture.control.protocolViolated)
}

@Test func aStopRacingFinishCannotLeaveTheWatcherBlocked() throws {
    for _ in 0..<200 {
        let fixture = try WatcherFixture()
        defer { withExtendedLifetime(fixture) {} }
        let sent = DispatchSemaphore(value: 0)
        let peer = fixture.peer
        Thread {
            let frame = try! RunnerFrameCodec.encode(TunnelRunnerCommand.stop)
            do { try RunnerFrameIO.writeFrame(frame, to: peer, stream: .helperToTunnel) }
            catch RunnerProtocolError.ioFailure(let code) { #expect(code == EPIPE || code == EINVAL) }
            catch { Issue.record("stop/finish write failed with \(error)") }
            sent.signal()
        }.start()
        let started = ContinuousClock.now
        fixture.control.finish()
        try #require(sent.wait(timeout: .now() + 2) == .success)
        #expect(started.duration(to: .now) < .seconds(2))
        #expect(!fixture.control.protocolViolated)
    }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["ZEOVPN_WAKE_FD_STRESS"] == "1"))
func wakePipesReturnDescriptorCountToBaseline() throws {
    func count() throws -> Int { try FileManager.default.contentsOfDirectory(atPath: "/dev/fd").filter { Int($0) != nil }.count }
    // Warm the Foundation thread machinery before taking the baseline.
    do { let fixture = try WatcherFixture(); fixture.control.finish() }
    let baseline = try count()
    for _ in 0..<200 {
        let fixture = try WatcherFixture()
        fixture.control.finish()
    }
    #expect(try count() == baseline)
}

/// The limit of a stalled reconnect and the helper can ask at the same time.
@Test func twoPausesBeforeTheLoopReturnsAreOne() throws {
    let fixture = try WatcherFixture()
    defer { withExtendedLifetime(fixture) {} }
    var pipes: [Int32] = [-1, -1]
    try #require(pipe(&pipes) == 0)
    defer { pipes.forEach { close($0) } }
    try #require(fcntl(pipes[0], F_SETFL, O_NONBLOCK) == 0)
    var buffer = [UInt8](repeating: 0, count: 8)
    #expect(fixture.control.takePause() == nil)
    fixture.control.attachCommandPipe(pipes[1])
    fixture.control.pause { false }
    #expect(read(pipes[0], &buffer, buffer.count) == -1)
    fixture.control.pause { true }
    fixture.control.pause { true }
    #expect(read(pipes[0], &buffer, buffer.count) == 1)
    #expect(fixture.control.takePause() == .stalled)
    #expect(fixture.control.takePause() == nil)
    fixture.control.pause { true }
    #expect(read(pipes[0], &buffer, buffer.count) == 1)
    #expect(fixture.control.takePause() == .stalled)
    fixture.control.detachCommandPipe()
    fixture.control.pause { true }
    #expect(fixture.control.takePause() == nil)
    fixture.control.finish()
}

/// Only a connection that stands is broken on the helper's word.
@Test func theHelpersPauseLeavesARunningRepairAlone() throws {
    let fixture = try WatcherFixture()
    defer { withExtendedLifetime(fixture) {} }
    var pipes: [Int32] = [-1, -1]
    try #require(pipe(&pipes) == 0)
    defer { pipes.forEach { close($0) } }
    fixture.control.attachCommandPipe(pipes[1])
    fixture.control.pauseStanding(until: .max)
    #expect(fixture.control.takePause() == nil)
    fixture.control.setStanding(true)
    // Too late: what it was made for may be over.
    fixture.control.pauseStanding(until: RunnerClock.nanoseconds)
    #expect(fixture.control.takePause() == nil)
    fixture.control.pauseStanding(until: .max)
    #expect(fixture.control.takePause() == .requested(deadline: .max))
    fixture.control.setStanding(false)
    fixture.control.pauseStanding(until: .max)
    #expect(fixture.control.takePause() == nil)
    fixture.control.detachCommandPipe()
    fixture.control.finish()
}
