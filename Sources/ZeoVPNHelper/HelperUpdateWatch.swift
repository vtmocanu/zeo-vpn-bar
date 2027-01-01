import Darwin
import PrivilegedIPC

/// Puts together what the helper needs to end itself after an update.
/// `Bootstrap` makes it before anything else, so that a file replaced while the
/// journal is read is noticed.
struct HelperUpdateWatch: Sendable {
    /// Off until a live test has shown that macOS starts the new helper for the
    /// next message, after an exit of the old one. While it is off, the helper
    /// runs until it is stopped or the Mac restarts, and counts no request.
    static let isEnabled = false

    /// Less than the time between two looks, so that the second look at the
    /// same file is enough although the timer is not exact.
    static let settleTime = Duration.seconds(4)

    let gate = OpenRequestGate()
    let path: String
    private let executable: ReplacedExecutable

    /// Nil when the helper's own file is not known; then it never ends itself.
    init?(path: String?) {
        guard let path, let executable = ReplacedExecutable(path: path, settleTime: Self.settleTime) else { return nil }
        self.path = path
        self.executable = executable
    }

    /// Every connection that `coordinator` serves must count its requests in
    /// ``gate``.
    ///
    /// The end is `_exit`, not `exit`: that would first run the exit handlers
    /// of all libraries while other threads still run and the gate is locked.
    /// If one of them blocked, every request would wait for good. macOS sees
    /// the same status 0.
    func makeExit(
        check: ReplacementBundleCheck, coordinator: LeaseCoordinator,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        end: @escaping @Sendable () -> Void = { _exit(0) }
    ) -> ReplacedHelperExit {
        ReplacedHelperExit(executable: executable, gate: gate, environment: .init(
            now: now, isComplete: { check.isComplete() }, hasNothingToLose: { coordinator.hasNothingToLose() }, end: end
        ))
    }
}
