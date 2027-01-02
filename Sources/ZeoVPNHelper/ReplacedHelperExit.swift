import Foundation

/// Ends the helper after an update of the app, once it has nothing left to do.
/// macOS then starts the new helper for the next message. It never stops a VPN.
///
/// It looks by a timer and not by an event of its own file: moving the app's
/// folder away, as an update can do, gives the files inside no event. The timer
/// also covers the last reply, the end of a connection and of a cleanup, so
/// nothing else has to call it. Who calls ``step()`` holds no lock of the gate,
/// the coordinator or the supervisor.
final class ReplacedHelperExit: @unchecked Sendable {
    struct Environment: Sendable {
        var now: @Sendable () -> ContinuousClock.Instant = { .now }
        /// The new app is there completely. Slow, and asked outside the gate.
        var isComplete: @Sendable () -> Bool
        /// Asked before the check of the app, and again with the gate closed to
        /// requests, so it must be quick.
        var hasNothingToLose: @Sendable () -> Bool
        /// Ends the process. Runs with the gate closed for good.
        var end: @Sendable () -> Void
    }

    enum Step: Equatable, Sendable {
        /// The helper's own file is in its place.
        case original
        /// The new app is still on its way, or another step is running.
        case waitingForApp
        /// Everything is there, but the helper is needed or has just started.
        case waitingForWork
        case ended
    }

    /// launchd starts a program again at the earliest ten seconds after its last
    /// start, so a message would otherwise have to wait for that.
    static let minimumRunningTime = Duration.seconds(12)
    /// An app that fails the check may still be copied, or never pass. The time
    /// to the next check doubles between these two.
    static let firstRecheck = Duration.seconds(10)
    static let longestRecheck = Duration.seconds(600)

    /// A check of the app that failed. One that passed is not kept: another of
    /// the app's files can change while the helper is still needed.
    private struct FailedCheck {
        let replacement: ReplacedExecutable.Replacement
        var next: ContinuousClock.Instant
        var wait: Duration
    }

    private let gate: OpenRequestGate
    private let environment: Environment
    private let started: ContinuousClock.Instant
    /// Held for a whole step. Comes before the gate's lock.
    private let lock = NSLock()
    private var executable: ReplacedExecutable
    private var failedCheck: FailedCheck?
    private var timer: (any DispatchSourceTimer)?

    init(executable: ReplacedExecutable, gate: OpenRequestGate, environment: Environment) {
        self.executable = executable
        self.gate = gate
        self.environment = environment
        started = environment.now()
    }

    deinit { timer?.cancel() }

    /// Calls ``step()`` again and again, on a queue of its own, as long as this
    /// object lives. A second call changes nothing.
    func startLooking(every interval: DispatchTimeInterval = .seconds(5), leeway: DispatchTimeInterval = .seconds(1)) {
        lock.withLock {
            guard timer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "helper-update", qos: .utility))
            timer.schedule(deadline: .now() + interval, repeating: interval, leeway: leeway)
            timer.setEventHandler { [weak self] in self?.step() }
            timer.resume()
            self.timer = timer
        }
    }

    /// Looks once, and ends the helper if everything allows it. A step that
    /// comes while another one runs does nothing.
    @discardableResult
    func step() -> Step {
        guard lock.try() else { return .waitingForApp }
        defer { lock.unlock() }
        let replacement: ReplacedExecutable.Replacement
        switch executable.look(now: environment.now()) {
        case .original:
            failedCheck = nil
            return .original
        case .missing, .settling:
            failedCheck = nil
            return .waitingForApp
        case .replaced(let found):
            replacement = found
        }
        // The slow check comes last, so that its answer is fresh at the end.
        guard environment.now() - started >= Self.minimumRunningTime, environment.hasNothingToLose() else { return .waitingForWork }
        guard isComplete(replacement) else { return .waitingForApp }
        let executable = executable
        let ended = gate.endIfIdle(
            mayEnd: { executable.isStillReplaced(by: replacement) && environment.hasNothingToLose() },
            end: environment.end
        )
        return ended ? .ended : .waitingForWork
    }

    private func isComplete(_ replacement: ReplacedExecutable.Replacement) -> Bool {
        let earlier = failedCheck.flatMap { $0.replacement == replacement ? $0 : nil }
        if let earlier, environment.now() < earlier.next { return false }
        if environment.isComplete() {
            failedCheck = nil
            return true
        }
        let wait = earlier.map { min($0.wait * 2, Self.longestRecheck) } ?? Self.firstRecheck
        failedCheck = FailedCheck(replacement: replacement, next: environment.now().advanced(by: wait), wait: wait)
        return false
    }
}
