import Dispatch
import EngineRunnerProtocol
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
/// the helper always sees the runner go. Right before, `report` may say why.
/// Only a confirmed reconnect gives the next one its own rescue.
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
    /// Its own queue: the process must end also when the report blocks.
    private let lastResort = DispatchQueue(label: "io.github.vtmocanu.zeo-vpn-bar.stall-last-resort")
    private let limit: DispatchTimeInterval
    private let grace: DispatchTimeInterval
    /// Gets a question to ask right before it acts: whether the reconnect it
    /// was started for is still the unconfirmed one.
    typealias Rescue = @Sendable (_ stillDue: () -> Bool) -> Void
    private let rescue: Rescue?
    /// Runs the work when a limit is over; nil means on `queue`.
    typealias Timer = @Sendable (_ limit: DispatchTimeInterval, _ work: @escaping @Sendable () -> Void) -> Void
    private let timer: Timer?
    /// The same for the grace; nil means on `escalation`.
    private let graceTimer: Timer?
    private let interrupt: @Sendable () -> Void
    private let report: (@Sendable () -> Void)?
    private let reportLimit: DispatchTimeInterval
    private let abandon: @Sendable () -> Void
    /// Bumped at each arm, disarm and finish: an older timer then does nothing.
    private var generation: UInt64 = 0
    private var armed = false
    private var rescued = false
    private var expiredValue = false
    private var finished = false

    init(limit: DispatchTimeInterval, grace: DispatchTimeInterval = .seconds(5), rescue: Rescue? = nil, timer: Timer? = nil,
         graceTimer: Timer? = nil,
         interrupt: @escaping @Sendable () -> Void, report: (@Sendable () -> Void)? = nil,
         reportLimit: DispatchTimeInterval = .seconds(1), abandon: @escaping @Sendable () -> Void) {
        self.limit = limit
        self.grace = grace
        self.rescue = rescue
        self.timer = timer
        self.graceTimer = graceTimer
        self.interrupt = interrupt
        self.report = report
        self.reportLimit = reportLimit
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

    /// The session returned: nothing fires afterwards. Once the end has begun,
    /// this waits for it, so the session cannot write a last frame as well.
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
        let end: @Sendable () -> Void = {
            // Under the lock to the end, see `finish`. So neither `report` nor
            // `abandon` may call this watchdog.
            self.lock.withLock {
                guard !self.finished else { return }
                if let report = self.report {
                    self.lastResort.asyncAfter(deadline: .now() + self.reportLimit) { self.abandon() }
                    report()
                }
                self.abandon()
            }
        }
        if let graceTimer { graceTimer(grace, end) } else { escalation.asyncAfter(deadline: .now() + grace, execute: end) }
        interrupt()
    }
}

/// Why a tunnel session ends, for the session itself and for the watchdog,
/// which reads it from another thread. Calls nothing while it holds its lock.
final class TunnelEnding: @unchecked Sendable {
    private let lock = NSLock()
    private var noted: TunnelExitCode?
    private var isInLoop = false
    private var isClaimed = false

    /// The reason that the session found, for example a refused cookie. After
    /// the claim it stays as it is.
    var failure: TunnelExitCode? {
        get { lock.withLock { noted } }
        set { lock.withLock { if !isClaimed { noted = newValue } } }
    }

    /// Runs the library's loop. Only a reconnect inside it can stand for a
    /// gateway that does not answer.
    func loop(_ body: () -> Int32) -> Int32 {
        lock.withLock { isInLoop = true }
        defer { lock.withLock { isInLoop = false } }
        return body()
    }

    /// Decides, once and for good, what to say for a session that did not end
    /// by itself: what the session finds afterwards changes nothing. A noted reason
    /// always comes first: the app tries again after `gatewayUnreachable`, and
    /// it must not do so after a refusal. Nil when the library has returned
    /// and only the clean-up hangs: then nothing is known.
    func claimReason() -> TunnelExitCode? {
        lock.withLock {
            if !isClaimed {
                isClaimed = true
                if noted == nil, isInLoop { noted = .gatewayUnreachable }
            }
            return noted
        }
    }
}
