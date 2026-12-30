#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation

/// Rendering evidence for scoped DNS (M3 D2c-2): one run of the fixed
/// `/usr/sbin/scutil --dns`, read through the strict `ResolverDump` parser.
/// The child gets no environment, `/dev/null` for standard input and error,
/// only the output pipe besides those, and default signal handling. Output
/// is capped at the parser's limit.
///
/// The caller's deadline bounds the whole run: no spawn starts at or after
/// it, and a result whose exit was observed after it is refused. A child
/// killed for the deadline or the cap is reaped within `reapGrace`; one still
/// unreaped then stays this reader's to reap, and no later read spawns while
/// it is pending. Each DNS driver owns one reader; it never runs inside a
/// network section.
final class ResolverRenderingReader: @unchecked Sendable {
    static func production() -> ResolverRenderingReader { ResolverRenderingReader(executable: "/usr/sbin/scutil") }

    enum Failure: Error, Equatable, Sendable {
        case spawnFailed
        /// The deadline passed before the child's exit was observed.
        case timedOut
        case oversized
        /// The child exited nonzero or by a signal.
        case exited
        case unreadable(ResolverDump.Unreadable)
        /// An earlier killed child is not yet reaped: nothing was spawned.
        case childPending
    }

    /// Fixed in production; tests point it at a script.
    let executable: String
    private let now: () -> ContinuousClock.Instant
    private let signal: (pid_t, Int32) -> Int32
    private let reapGrace: Duration
    private let lock = NSLock()
    private var pending: pid_t?
    /// Test seam: runs after an exit is observed, before the deadline check.
    var exitObserved: (() -> Void)?

    init(executable: String, now: @escaping () -> ContinuousClock.Instant = { ContinuousClock.now },
         signal: @escaping (pid_t, Int32) -> Int32 = { Darwin.kill($0, $1) }, reapGrace: Duration = .seconds(1)) {
        self.executable = executable; self.now = now; self.signal = signal; self.reapGrace = reapGrace
    }

    /// Whether a killed child still awaits its reap.
    var hasPendingChild: Bool { lock.withLock { pending != nil } }

    /// Reaps a pending child if it has exited; true when none is pending.
    func reapPending() -> Bool {
        lock.withLock {
            guard let pid = pending else { return true }
            var status: Int32 = 0
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid || (result < 0 && errno == ECHILD) { pending = nil }
            return pending == nil
        }
    }

    func read(until deadline: ContinuousClock.Instant) -> Result<ResolverDump, Failure> {
        guard reapPending() else { return .failure(.childPending) }
        guard now() < deadline else { return .failure(.timedOut) }
        var fds: [Int32] = [-1, -1]
        guard pipe(&fds) == 0 else { return .failure(.spawnFailed) }
        let readEnd = fds[0], writeEnd = fds[1]
        guard fcntl(readEnd, F_SETFD, FD_CLOEXEC) == 0, fcntl(writeEnd, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(readEnd, F_SETFL, O_NONBLOCK) == 0 else {
            close(readEnd); close(writeEnd)
            return .failure(.spawnFailed)
        }
        let spawned = spawn(output: writeEnd)
        close(writeEnd)
        guard let pid = spawned else {
            close(readEnd)
            return .failure(.spawnFailed)
        }
        let collected = collect(from: readEnd, until: deadline)
        close(readEnd)
        guard case .success(let bytes) = collected else {
            killAndReap(pid)
            if case .failure(let failure) = collected { return .failure(failure) }
            return .failure(.timedOut)
        }
        switch awaitExit(pid, until: deadline) {
        case .pending:
            killAndReap(pid)
            return .failure(.timedOut)
        case .unwaitable:
            // Never signalled: the PID may no longer be this child's.
            return .failure(.exited)
        case .exited(let status):
            exitObserved?()
            // Observed at or past the deadline: late evidence is no evidence.
            guard now() < deadline else { return .failure(.timedOut) }
            // Exited normally with status zero.
            guard status & 0x7f == 0, (status >> 8) & 0xff == 0 else { return .failure(.exited) }
            return ResolverDump.parse(bytes).mapError { .unreadable($0) }
        }
    }

    /// SIGKILL, then a reap bounded by `reapGrace`; a child still unreaped
    /// becomes pending, owned by this reader.
    private func killAndReap(_ pid: pid_t) {
        _ = signal(pid, SIGKILL)
        let limit = now() + reapGrace
        while true {
            var status: Int32 = 0
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid || (result < 0 && errno != EINTR) { return }
            if now() >= limit {
                lock.withLock { pending = pid }
                return
            }
            usleep(2_000)
        }
    }

    private func spawn(output: Int32) -> pid_t? {
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { return nil }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { return nil }
        defer { posix_spawnattr_destroy(&attributes) }
        guard posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, output, 1) == 0,
              posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) == 0 else { return nil }
        var mask = sigset_t()
        var defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL)
        sigdelset(&defaults, SIGSTOP)
        // Close-on-exec by default: the child holds only descriptors 0 to 2.
        let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
        guard posix_spawnattr_setflags(&attributes, flags) == 0,
              posix_spawnattr_setsigmask(&attributes, &mask) == 0,
              posix_spawnattr_setsigdefault(&attributes, &defaults) == 0 else { return nil }
        let path = strdup(executable), argument = strdup("--dns")
        defer { free(path); free(argument) }
        guard let path, let argument else { return nil }
        var args: [UnsafeMutablePointer<CChar>?] = [path, argument, nil]
        var environment: [UnsafeMutablePointer<CChar>?] = [nil]
        var pid: pid_t = 0
        guard posix_spawn(&pid, path, &actions, &attributes, &args, &environment) == 0 else { return nil }
        return pid
    }

    /// Reads to end of file, at most one byte past the cap.
    private func collect(from fd: Int32, until deadline: ContinuousClock.Instant) -> Result<[UInt8], Failure> {
        var bytes: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            let remaining = Self.milliseconds(from: now(), until: deadline)
            guard remaining > 0 else { return .failure(.timedOut) }
            var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&poller, 1, remaining)
            if ready < 0 {
                if errno == EINTR { continue }
                return .failure(.timedOut)
            }
            if ready == 0 { continue }
            let count = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count == 0 { return .success(bytes) }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return .failure(.timedOut)
            }
            bytes.append(contentsOf: chunk[0..<count])
            if bytes.count > ResolverDump.maximumBytes { return .failure(.oversized) }
        }
    }

    private enum Exit { case exited(Int32), pending, unwaitable }

    /// Polls for the exit until the deadline.
    private func awaitExit(_ pid: pid_t, until deadline: ContinuousClock.Instant) -> Exit {
        while true {
            var status: Int32 = 0
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { return .exited(status) }
            if result < 0, errno != EINTR { return .unwaitable }
            guard now() < deadline else { return .pending }
            usleep(2_000)
        }
    }

    private static func milliseconds(from instant: ContinuousClock.Instant, until deadline: ContinuousClock.Instant) -> Int32 {
        let left = instant.duration(to: deadline)
        guard left > .zero else { return 0 }
        let (seconds, attoseconds) = left.components
        let total = seconds * 1_000 + attoseconds / 1_000_000_000_000_000 + 1
        return Int32(clamping: total)
    }
}
#endif
