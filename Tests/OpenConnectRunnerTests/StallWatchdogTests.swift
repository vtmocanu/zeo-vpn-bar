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

@Test func aSessionThatEndsAfterTheInterruptIsNotAbandoned() {
    let signals = Signals(), watchdog = signals.watchdog(limit: 50, grace: 1_000)
    watchdog.arm()
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
    watchdog.finish()
    #expect(signals.abandoned.wait(timeout: .now() + 2) == .timedOut)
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

@Test func aConfirmedReconnectAfterTheRescueEndsTheLimitAndTheNextOneHasItsOwnRescue() {
    let signals = Signals(), rescued = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(300), grace: .milliseconds(50), rescue: { if $0() { rescued.signal() } },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    for _ in 0..<2 {
        watchdog.arm()
        #expect(rescued.wait(timeout: .now() + 10) == .success)
        watchdog.disarm()
    }
    #expect(signals.interrupted.wait(timeout: .now() + 1) == .timedOut && !watchdog.expired)
}

/// The rescue acted, then the reconnect was confirmed, then the loop ended
/// because of the rescue: the reconnect it starts with has a limit and no
/// rescue. Without the confirmation the running limit is not extended.
@Test(arguments: [true, false]) func theLoopAfterARescueHasALimitAndNoSecondRescue(confirmed: Bool) {
    let signals = Signals(), rescued = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(500), grace: .milliseconds(50), rescue: { if $0() { rescued.signal() } },
                                 interrupt: { signals.interrupted.signal() }, abandon: { signals.abandoned.signal() })
    let started = DispatchTime.now()
    watchdog.arm()
    #expect(rescued.wait(timeout: .now() + 10) == .success)
    if confirmed { watchdog.disarm() }
    #expect(signals.interrupted.wait(timeout: started + 0.8) == .timedOut)
    watchdog.armAfterRescue()
    #expect(signals.interrupted.wait(timeout: .now() + 10) == .success)
    let took = Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1e9
    #expect(confirmed ? took >= 1.25 : took < 1.25, "took \(took)")
    #expect(watchdog.expired && rescued.wait(timeout: .now()) == .timedOut)
}

/// Timers that the test fires itself.
private final class HeldTimers: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [@Sendable () -> Void] = []
    var count: Int { lock.withLock { held.count } }
    func hold(_ work: @escaping @Sendable () -> Void) { lock.withLock { held.append(work) } }
    func fire(_ index: Int) { lock.withLock { held[index] }() }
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
