import Dispatch
import Foundation

/// Bounds one whole reconnect the library makes inside its running loop.
///
/// The library's reconnect timeout counts only the pauses between attempts,
/// so a gateway that accepts the connection and then stays silent would block
/// the loop forever. Armed when a reconnect starts, disarmed when it is
/// confirmed; retries do not extend it and an idle tunnel never arms it.
///
/// When the limit is over, `rescue` runs once: the session tries again with
/// the sign-in it has, and the limit starts a second and last time. After
/// that, or without a rescue, it expires: it interrupts the library, and if
/// the session still has not ended after the grace it ends the process, so
/// the helper always sees the runner go. Only a confirmed reconnect gives the
/// next one its own rescue.
///
/// Dispatch uptime does not advance during system sleep, so a sleep in the
/// middle of a reconnect does not use up the limit.
final class StallWatchdog: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "io.github.vtmocanu.zeo-vpn-bar.stall")
    /// Its own queue: an interrupt that blocks must not hold up the escalation.
    private let escalation = DispatchQueue(label: "io.github.vtmocanu.zeo-vpn-bar.stall-escalation")
    /// Its own queue, too: a rescue that blocks must not hold up the limit.
    private let rescuer = DispatchQueue(label: "io.github.vtmocanu.zeo-vpn-bar.stall-rescue")
    private let limit: DispatchTimeInterval
    private let grace: DispatchTimeInterval
    /// Gets a question to ask right before it acts: whether the reconnect it
    /// was started for is still the unconfirmed one.
    typealias Rescue = @Sendable (_ stillDue: () -> Bool) -> Void
    private let rescue: Rescue?
    /// Runs the work when a limit is over; nil means on `queue`.
    typealias Timer = @Sendable (_ limit: DispatchTimeInterval, _ work: @escaping @Sendable () -> Void) -> Void
    private let timer: Timer?
    private let interrupt: @Sendable () -> Void
    private let abandon: @Sendable () -> Void
    /// Bumped at each arm, disarm and finish: an older timer then does nothing.
    private var generation: UInt64 = 0
    private var armed = false
    private var rescued = false
    private var expiredValue = false
    private var finished = false

    init(limit: DispatchTimeInterval, grace: DispatchTimeInterval = .seconds(5), rescue: Rescue? = nil, timer: Timer? = nil,
         interrupt: @escaping @Sendable () -> Void, abandon: @escaping @Sendable () -> Void) {
        self.limit = limit
        self.grace = grace
        self.rescue = rescue
        self.timer = timer
        self.interrupt = interrupt
        self.abandon = abandon
    }

    var expired: Bool { lock.withLock { expiredValue } }

    /// Starts the limit; does nothing while it already runs.
    func arm() {
        lock.lock(); defer { lock.unlock() }
        guard !finished, !expiredValue, !armed else { return }
        armed = true
        rescued = false
        generation += 1
        startLimit(generation)
    }

    /// The loop runs again after a rescue. The reconnect may have been
    /// confirmed between the rescue and the end of the loop, which ended the
    /// limit; the one that follows now has a limit, too, but no rescue left.
    func armAfterRescue() {
        lock.lock(); defer { lock.unlock() }
        guard !finished, !expiredValue, !armed else { return }
        armed = true
        rescued = true
        generation += 1
        startLimit(generation)
    }

    private func startLimit(_ current: UInt64) {
        let work: @Sendable () -> Void = { [weak self] in self?.limitReached(current) }
        if let timer { timer(limit, work) } else { queue.asyncAfter(deadline: .now() + limit, execute: work) }
    }

    func disarm() {
        lock.withLock { armed = false; generation += 1 }
    }

    /// The session returned: nothing fires afterwards.
    func finish() {
        lock.withLock { finished = true; generation += 1 }
    }

    private func limitReached(_ timer: UInt64) {
        enum Step { case nothing, rescue, expire }
        let step: Step = lock.withLock {
            guard !finished, timer == generation else { return .nothing }
            if rescue != nil, !rescued {
                rescued = true
                // Before the rescue runs: one that blocks is bounded, too.
                startLimit(timer)
                return .rescue
            }
            expiredValue = true
            return .expire
        }
        switch step {
        case .nothing: return
        case .rescue: rescuer.async { self.rescue? { self.isDue(timer) } }
        case .expire: expire()
        }
    }

    private func isDue(_ timer: UInt64) -> Bool {
        lock.withLock { !finished && !expiredValue && timer == generation }
    }

    private func expire() {
        // Held strongly: the process must still end if the session does not.
        escalation.asyncAfter(deadline: .now() + grace) {
            guard !self.lock.withLock({ self.finished }) else { return }
            self.abandon()
        }
        interrupt()
    }
}
