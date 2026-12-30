import Dispatch
import Foundation

/// Bounds one whole reconnect the library makes inside its running loop.
///
/// The library's reconnect timeout counts only the pauses between attempts,
/// so a gateway that accepts the connection and then stays silent would block
/// the loop forever. Armed when a reconnect starts, disarmed when it is
/// confirmed; retries do not extend it and an idle tunnel never arms it. On expiry it interrupts the
/// library, and if the session still has not ended after the grace it ends
/// the process, so the helper always sees the runner go.
///
/// Dispatch uptime does not advance during system sleep, so a sleep in the
/// middle of a reconnect does not use up the limit.
final class StallWatchdog: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "io.github.vtmocanu.zeo-vpn-bar.stall")
    /// Its own queue: an interrupt that blocks must not hold up the escalation.
    private let escalation = DispatchQueue(label: "io.github.vtmocanu.zeo-vpn-bar.stall-escalation")
    private let limit: DispatchTimeInterval
    private let grace: DispatchTimeInterval
    private let interrupt: @Sendable () -> Void
    private let abandon: @Sendable () -> Void
    /// Bumped at each arm, disarm and finish: an older timer then does nothing.
    private var generation: UInt64 = 0
    private var armed = false
    private var expiredValue = false
    private var finished = false

    init(limit: DispatchTimeInterval, grace: DispatchTimeInterval = .seconds(5),
         interrupt: @escaping @Sendable () -> Void, abandon: @escaping @Sendable () -> Void) {
        self.limit = limit
        self.grace = grace
        self.interrupt = interrupt
        self.abandon = abandon
    }

    var expired: Bool { lock.withLock { expiredValue } }

    /// Starts the limit; does nothing while it already runs.
    func arm() {
        lock.lock(); defer { lock.unlock() }
        guard !finished, !expiredValue, !armed else { return }
        armed = true
        generation += 1
        let current = generation
        queue.asyncAfter(deadline: .now() + limit) { [weak self] in self?.expire(current) }
    }

    func disarm() {
        lock.withLock { armed = false; generation += 1 }
    }

    /// The session returned: nothing fires afterwards.
    func finish() {
        lock.withLock { finished = true; generation += 1 }
    }

    private func expire(_ timer: UInt64) {
        let fires = lock.withLock {
            guard !finished, timer == generation else { return false }
            expiredValue = true
            return true
        }
        guard fires else { return }
        // Held strongly: the process must still end if the session does not.
        escalation.asyncAfter(deadline: .now() + grace) {
            guard !self.lock.withLock({ self.finished }) else { return }
            self.abandon()
        }
        interrupt()
    }
}
