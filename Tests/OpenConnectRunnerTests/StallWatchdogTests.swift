import Darwin
import EngineRunnerProtocol
import Foundation
@testable import OpenConnectRunnerCore
import Testing

private final class Signals: @unchecked Sendable {
    let interrupted = DispatchSemaphore(value: 0)
    let abandoned = DispatchSemaphore(value: 0)
    func watchdog(limit: Int, grace: Int = 50) -> StallWatchdog {
        StallWatchdog(limit: .milliseconds(limit), grace: .milliseconds(grace),
                      interrupt: { self.interrupted.signal() }, abandon: { self.abandoned.signal() })
    }
}

@Test func anArmedWatchdogInterruptsThenAbandonsASessionThatNeverEnds() {
    let signals = Signals(), watchdog = signals.watchdog(limit: 50)
    watchdog.arm()
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
    #expect(watchdog.expired)
    #expect(signals.abandoned.wait(timeout: .now() + 10) == .success)
}

@Test func anInterruptThatBlocksDoesNotHoldUpTheEscalation() {
    let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), abandoned = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(50), grace: .milliseconds(50),
                                 interrupt: { entered.signal(); release.wait() }, abandon: { abandoned.signal() })
    defer { release.signal() }
    watchdog.arm()
    #expect(entered.wait(timeout: .now() + 10) == .success)
    #expect(abandoned.wait(timeout: .now() + 10) == .success)
}

@Test func aSessionThatEndsAfterTheInterruptIsNotAbandoned() throws {
    let signals = Signals(), limits = HeldTimers(), graces = HeldTimers()
    let watchdog = StallWatchdog(limit: .seconds(120), timer: { limits.hold($1) }, graceTimer: { graces.hold($1) },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    watchdog.arm()
    try #require(limits.count == 1)
    limits.fire(0)
    #expect(signals.interrupted.wait(timeout: .now()) == .success)
    try #require(graces.count == 1)
    watchdog.finish()
    graces.fire(0)
    #expect(signals.abandoned.wait(timeout: .now()) == .timedOut)
}

@Test func aRescueRunsOnceAndASecondLimitThenExpires() {
    let signals = Signals(), rescued = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(400), grace: .milliseconds(50), rescue: { if $0() { rescued.signal() } },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    let started = DispatchTime.now()
    watchdog.arm()
    #expect(rescued.wait(timeout: .now() + 10) == .success)
    #expect(!watchdog.expired)
    // A retry after the rescue neither extends the limit nor gives another one.
    watchdog.arm()
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
    #expect(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds >= 750_000_000)
    #expect(watchdog.expired && rescued.wait(timeout: .now() + 0.5) == .timedOut)
    #expect(signals.abandoned.wait(timeout: .now() + 10) == .success)
}

@Test func aConfirmedReconnectAfterTheRescueEndsTheLimitAndTheNextOneHasItsOwnRescue() throws {
    let signals = Signals(), rescued = DispatchSemaphore(value: 0), timers = HeldTimers()
    let watchdog = StallWatchdog(limit: .seconds(120), grace: .milliseconds(50), rescue: { if $0() { rescued.signal() } },
                                 timer: { timers.hold($1) },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    for first in [0, 2] {
        watchdog.arm()
        try #require(timers.count == first + 1)
        timers.fire(first)
        #expect(rescued.wait(timeout: .now() + 10) == .success)
        // The limit after the rescue; it is over only after the confirmation.
        try #require(timers.count == first + 2)
        watchdog.disarm()
        timers.fire(first + 1)
        #expect(!watchdog.expired && timers.count == first + 2)
    }
    #expect(signals.interrupted.wait(timeout: .now()) == .timedOut)
}

/// The rescue acted, then the reconnect was confirmed, then the loop ended
/// because of the rescue: the reconnect it starts with has a limit and no
/// rescue. Without the confirmation the running limit is not extended.
@Test(arguments: [true, false]) func theLoopAfterARescueHasALimitAndNoSecondRescue(confirmed: Bool) throws {
    let signals = Signals(), rescued = DispatchSemaphore(value: 0), timers = HeldTimers()
    let watchdog = StallWatchdog(limit: .seconds(120), grace: .milliseconds(50), rescue: { if $0() { rescued.signal() } },
                                 timer: { timers.hold($1) },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    watchdog.arm()
    try #require(timers.count == 1)
    timers.fire(0)
    #expect(rescued.wait(timeout: .now() + 10) == .success)
    try #require(timers.count == 2)
    if confirmed { watchdog.disarm() }
    watchdog.armAfterRescue()
    // Confirmed: a new limit, and the one from before counts no more. Not
    // confirmed: the running one stays the only one.
    try #require(timers.count == (confirmed ? 3 : 2))
    if confirmed { timers.fire(1) }
    #expect(!watchdog.expired)
    timers.fire(confirmed ? 2 : 1)
    #expect(watchdog.expired && timers.count == (confirmed ? 3 : 2))
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
    #expect(rescued.wait(timeout: .now() + 0.5) == .timedOut)
}

/// Timers that the test fires itself.
private final class HeldTimers: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [(@Sendable () -> Void)?] = []
    var count: Int { lock.withLock { held.count } }
    func hold(_ work: @escaping @Sendable () -> Void) { lock.withLock { held.append(work) } }
    /// Each fires once and is let go: it may hold the watchdog, which holds this.
    func fire(_ index: Int) {
        let work = lock.withLock {
            defer { held[index] = nil }
            return held[index]
        }
        work?()
    }
}

/// A reconnect is asked for while one runs whose rescue is used: neither its
/// limit nor its rescue starts again.
@Test func aRequestDuringARescuedReconnectChangesNothing() throws {
    let signals = Signals(), rescued = DispatchSemaphore(value: 0), timers = HeldTimers()
    let watchdog = StallWatchdog(limit: .seconds(120), grace: .milliseconds(50), rescue: { if $0() { rescued.signal() } },
                                 timer: { timers.hold($1) },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    watchdog.arm()
    try #require(timers.count == 1)
    timers.fire(0)
    #expect(rescued.wait(timeout: .now() + 10) == .success)
    try #require(timers.count == 2 && !watchdog.expired)
    watchdog.arm()
    #expect(timers.count == 2 && !watchdog.expired)
    timers.fire(1)
    #expect(watchdog.expired && timers.count == 2)
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
    #expect(rescued.wait(timeout: .now() + 0.5) == .timedOut)
}

@Test func aRescueThatBlocksDoesNotHoldUpTheLimit() {
    let signals = Signals(), entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(100), grace: .milliseconds(50), rescue: { _ in entered.signal(); release.wait() },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    defer { release.signal() }
    watchdog.arm()
    #expect(entered.wait(timeout: .now() + 10) == .success)
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
}

/// The reconnect is confirmed after the limit, but before the rescue acts:
/// the rescue is told no, also when the next reconnect already runs.
@Test(arguments: [false, true]) func aLateRescueNeverActsOnAnotherReconnect(nextRuns: Bool) {
    let signals = Signals(), entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
    let answered = DispatchSemaphore(value: 0), acted = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(200), grace: .milliseconds(50), rescue: { stillDue in
        entered.signal(); release.wait()
        if stillDue() { acted.signal() }
        answered.signal()
    }, interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    watchdog.arm()
    #expect(entered.wait(timeout: .now() + 10) == .success)
    watchdog.disarm()
    if nextRuns { watchdog.arm() }
    release.signal()
    #expect(answered.wait(timeout: .now() + 10) == .success)
    #expect(acted.wait(timeout: .now()) == .timedOut)
    watchdog.finish()
    release.signal()
}

@Test(arguments: [true, false]) func aSettledOrFinishedSessionNeverExpires(finishes: Bool) {
    let signals = Signals(), watchdog = signals.watchdog(limit: 500)
    watchdog.arm()
    if finishes { watchdog.finish(); watchdog.arm() } else { watchdog.disarm() }
    #expect(signals.interrupted.wait(timeout: .now() + 1.5) == .timedOut)
    #expect(!watchdog.expired)
}

@Test func armingAgainDoesNotExtendTheLimitButANewReconnectStartsOver() {
    let signals = Signals(), watchdog = signals.watchdog(limit: 1_000)
    let started = DispatchTime.now()
    watchdog.arm()
    #expect(signals.interrupted.wait(timeout: started + 0.7) == .timedOut)
    watchdog.arm()
    #expect(signals.interrupted.wait(timeout: started + 1.6) == .success)
    let second = Signals(), renewed = second.watchdog(limit: 1_000)
    renewed.arm(); renewed.disarm(); renewed.arm()
    #expect(second.interrupted.wait(timeout: .now() + 10) == .success)
    #expect(renewed.expired)
}

// MARK: The reason of a session that did not end by itself

/// The app tries again after `gatewayUnreachable` only, so a refusal that the
/// session has noted must never turn into it.
@Test func aNotedReasonComesBeforeAnUnreachableGateway() {
    for reason in TunnelExitCode.allCases {
        let inside = TunnelEnding(), outside = TunnelEnding()
        inside.failure = reason; outside.failure = reason
        #expect(inside.loop { inside.claimReason() == reason ? 1 : 0 } == 1)
        #expect(outside.claimReason() == reason)
    }
}

/// Without a noted reason only a library that is still in its loop counts as
/// an unreachable gateway, not a clean-up that hangs after it. What was
/// claimed stays, also when the session finds a reason later.
@Test func theClaimedReasonIsFinal() {
    let stuck = TunnelEnding(), cleaning = TunnelEnding()
    #expect(stuck.loop { stuck.claimReason() == .gatewayUnreachable ? 1 : 0 } == 1)
    #expect(cleaning.loop { 7 } == 7)
    #expect(cleaning.claimReason() == nil)
    stuck.failure = .sessionRejected; cleaning.failure = .sessionRejected
    #expect(stuck.claimReason() == .gatewayUnreachable && stuck.failure == .gatewayUnreachable)
    #expect(cleaning.claimReason() == nil)
}

@Test func theReasonIsReportedBeforeTheEnd() {
    let steps = DispatchSemaphore(value: 0), reported = DispatchSemaphore(value: 0), early = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(50), grace: .milliseconds(50), interrupt: {},
                                 report: { reported.signal() },
                                 abandon: { if reported.wait(timeout: .now()) == .success { reported.signal() } else { early.signal() }; steps.signal() })
    watchdog.arm()
    #expect(steps.wait(timeout: .now() + 10) == .success)
    #expect(early.wait(timeout: .now()) == .timedOut)
}

/// The end needs neither the report nor the lock that is held during it.
@Test func aReportThatBlocksDoesNotHoldUpTheEnd() {
    let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), abandoned = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(50), grace: .milliseconds(50), interrupt: {},
                                 report: { entered.signal(); release.wait() }, reportLimit: .milliseconds(200),
                                 abandon: { abandoned.signal() })
    defer { release.signal() }
    watchdog.arm()
    #expect(entered.wait(timeout: .now() + 10) == .success)
    #expect(abandoned.wait(timeout: .now() + 10) == .success)
}

/// A session that ended writes its own last frame: no report, and no timer
/// that could cut that frame off.
@Test func aSessionThatEndedIsNeitherReportedNorEnded() throws {
    let interrupted = DispatchSemaphore(value: 0), reported = DispatchSemaphore(value: 0), abandoned = DispatchSemaphore(value: 0)
    let graces = HeldTimers()
    let watchdog = StallWatchdog(limit: .milliseconds(50), graceTimer: { graces.hold($1) }, interrupt: { interrupted.signal() },
                                 report: { reported.signal() }, reportLimit: .milliseconds(50), abandon: { abandoned.signal() })
    watchdog.arm()
    #expect(interrupted.wait(timeout: .now() + 10) == .success)
    try #require(graces.count == 1)
    watchdog.finish()
    graces.fire(0)
    #expect(reported.wait(timeout: .now()) == .timedOut)
    #expect(abandoned.wait(timeout: .now() + 0.5) == .timedOut)
}

/// While the end runs, a session that returns after all waits in `finish`.
@Test func aSessionThatReturnsDuringTheEndWaits() {
    let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
    let arrived = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(50), grace: .milliseconds(50), interrupt: {},
                                 report: { entered.signal(); release.wait() }, abandon: {})
    watchdog.arm()
    #expect(entered.wait(timeout: .now() + 10) == .success)
    Thread { arrived.signal(); watchdog.finish(); finished.signal() }.start()
    #expect(arrived.wait(timeout: .now() + 10) == .success)
    #expect(finished.wait(timeout: .now() + 0.5) == .timedOut)
    release.signal()
    #expect(finished.wait(timeout: .now() + 10) == .success)
}

/// Closed when the last one that uses them is done, a thread included.
private final class RunnerSockets: Sendable {
    let runner: Int32
    let helper: Int32
    init() throws {
        var pair: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        (runner, helper) = (pair[0], pair[1])
    }
    deinit { close(runner); close(helper) }
}

private func bytesWaiting(_ descriptor: Int32) -> Int32 {
    // FIONREAD, a macro that Swift does not import: _IOR('f', 127, int).
    let bytesToRead: UInt = 0x4004_667F
    var count: Int32 = 0
    return ioctl(descriptor, bytesToRead, &count) == 0 ? count : -1
}

@Test func theLastFrameNeitherMixesWithAnotherOneNorWaitsForIt() throws {
    let sockets = try RunnerSockets()
    defer { withExtendedLifetime(sockets) {} }
    var timeout = timeval(tv_sec: 10, tv_usec: 0)
    try #require(setsockopt(sockets.helper, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
    let control = try AuthControl(descriptor: sockets.runner)
    let done = DispatchSemaphore(value: 0)
    // Another frame is being written.
    control.tunnelFrames.lock()
    Thread { withExtendedLifetime(sockets) { control.sendLast { .gatewayUnreachable } }; done.signal() }.start()
    let returned = done.wait(timeout: .now() + 10)
    #expect(bytesWaiting(sockets.helper) == 0)
    control.tunnelFrames.unlock()
    try #require(returned == .success)
    control.sendLast { nil }
    #expect(bytesWaiting(sockets.helper) == 0)
    control.sendLast { .sessionRejected }
    var budget = RunnerStreamBudget()
    let frame = try RunnerFrameIO.readFrame(from: sockets.helper, stream: .tunnelToHelper, budget: &budget)
    #expect(try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) } == .exited(.sessionRejected))
    #expect(bytesWaiting(sockets.helper) == 0)
}

@Test func aHelperThatDoesNotReadDoesNotHoldUpTheLastFrame() throws {
    let sockets = try RunnerSockets()
    defer { withExtendedLifetime(sockets) {} }
    let control = try AuthControl(descriptor: sockets.runner)
    let flags = fcntl(sockets.runner, F_GETFL)
    try #require(fcntl(sockets.runner, F_SETFL, flags | O_NONBLOCK) == 0)
    let filler = [UInt8](repeating: 0, count: 1_024)
    while write(sockets.runner, filler, filler.count) > 0 {}
    var one: UInt8 = 0
    while write(sockets.runner, &one, 1) > 0 {}
    try #require(errno == EAGAIN && fcntl(sockets.runner, F_SETFL, flags) == 0)
    let waiting = bytesWaiting(sockets.helper)
    let started = ContinuousClock.now
    control.sendLast { .gatewayUnreachable }
    // A write that waits would take its limit of 5 seconds.
    #expect(started.duration(to: .now) < .seconds(4))
    #expect(bytesWaiting(sockets.helper) == waiting)
}
