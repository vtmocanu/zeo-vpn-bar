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
