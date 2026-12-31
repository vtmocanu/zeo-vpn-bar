import Foundation

/// Ends the helper after an update of the app, once it has nothing left to do.
/// macOS then starts the new helper for the next message. It never stops a VPN.
///
/// Only the steps are here. Who calls ``step()`` holds no lock of the gate, the
/// coordinator or the supervisor.
final class ReplacedHelperExit: @unchecked Sendable {
    struct Environment: Sendable {
        var now: @Sendable () -> ContinuousClock.Instant = { .now }
        /// The new app is there completely. Slow, and asked outside the gate.
        var isComplete: @Sendable () -> Bool
        /// Asked with the gate closed to requests, so it must be quick.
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

    private struct Check {
        let replacement: ReplacedExecutable.Replacement
        var isComplete: Bool
        var next: ContinuousClock.Instant
        var wait: Duration
    }

    private let gate: OpenRequestGate
    private let environment: Environment
    private let started: ContinuousClock.Instant
    /// Held for a whole step. Comes before the gate's lock.
    private let lock = NSLock()
    private var executable: ReplacedExecutable
    private var check: Check?

    init(executable: ReplacedExecutable, gate: OpenRequestGate, environment: Environment) {
        self.executable = executable
        self.gate = gate
        self.environment = environment
        started = environment.now()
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
            check = nil
            return .original
        case .missing, .settling:
            check = nil
            return .waitingForApp
        case .replaced(let found):
            replacement = found
        }
        guard isComplete(replacement) else { return .waitingForApp }
        guard environment.now() - started >= Self.minimumRunningTime else { return .waitingForWork }
        let executable = executable
        let ended = gate.endIfIdle(
            mayEnd: { executable.isStillReplaced(by: replacement) && environment.hasNothingToLose() },
            end: environment.end
        )
        return ended ? .ended : .waitingForWork
    }

    private func isComplete(_ replacement: ReplacedExecutable.Replacement) -> Bool {
        let earlier = check.flatMap { $0.replacement == replacement ? $0 : nil }
        if let earlier, earlier.isComplete || environment.now() < earlier.next { return earlier.isComplete }
        let isComplete = environment.isComplete()
        let wait = earlier.map { min($0.wait * 2, Self.longestRecheck) } ?? Self.firstRecheck
        check = Check(replacement: replacement, isComplete: isComplete, next: environment.now().advanced(by: wait), wait: wait)
        return isComplete
    }
}
