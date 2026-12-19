import Darwin
import Foundation
import SessionBrokerCore

/// Which lane stream a relayed line came from.
public enum LaneStream: String, Sendable {
    case stdout
    case stderr
}

/// What the relay hands the broker, on the relay's own thread.
public enum LaneOutputEvent: Equatable, Sendable {
    /// One line without its newline. `truncated` marks a chunk of a line
    /// longer than the line cap; the rest follows as further chunks.
    case line(LaneStream, [UInt8], truncated: Bool)
    /// The lane passed the output cap; later output is read and discarded.
    case overflow
}

/// Why the broker stopped a lane.
public enum CancelReason: String, Sendable {
    case endOfInput
    case deadline
    case lifetime
    case overflow
    case abort
}

/// How the lane process ended.
public enum LaneTermination: Equatable, Sendable {
    case exited(Int32)
    case signaled(Int32)
    /// The exit could not be observed or decoded: restoration is unknown.
    case unknown(String)

    /// The status the exit table grades: a signal maps to 128 plus its
    /// number. Nil when the termination is unknown.
    public var gradedStatus: Int32? {
        switch self {
        case .exited(let code): return code
        case .signaled(let signal): return 128 + signal
        case .unknown: return nil
        }
    }

    init(waitStatus status: Int32) {
        let signal = status & 0x7f
        if signal == 0 { self = .exited((status >> 8) & 0xff) }
        else if signal != 0x7f { self = .signaled(signal) }
        else { self = .unknown("stopped status \(status)") }
    }
}

public struct LaneRunResult: Equatable, Sendable {
    public let termination: LaneTermination
    public let reports: [LaneReport]
    public let outputBytes: Int
    public let overflowed: Bool
    public let cancelReason: CancelReason?
    /// Signals the broker sent to the lane's process group, in order.
    public let signalsSent: [Int32]
    /// Processes still in the lane's group after the lane exited; each was
    /// killed before the lane was reaped.
    public let strayProcesses: Int
    /// True only on confirmed evidence: the exit was observed and reaped,
    /// every stray was seen gone, and the relay reached a clean end of file.
    /// Otherwise restoration is unknown.
    public let groupCleared: Bool
}

public struct LaneLimits: Sendable {
    public var outputBytes: Int
    public var lineBytes: Int
    public var maximumReports: Int
    /// After SIGINT, for the lane's own cleanup.
    public var interruptGrace: Duration
    /// After SIGTERM, before SIGKILL.
    public var terminateGrace: Duration
    /// For strays to disappear after SIGKILL, and for the relay to reach EOF.
    public var settle: Duration

    public init(outputBytes: Int, lineBytes: Int, maximumReports: Int, interruptGrace: Duration,
                terminateGrace: Duration, settle: Duration) {
        self.outputBytes = outputBytes
        self.lineBytes = lineBytes
        self.maximumReports = maximumReports
        self.interruptGrace = interruptGrace
        self.terminateGrace = terminateGrace
        self.settle = settle
    }

    public static let production = LaneLimits(
        outputBytes: 64 * 1024 * 1024, lineBytes: 16 * 1024, maximumReports: 10_000,
        interruptGrace: .seconds(30), terminateGrace: .seconds(5), settle: .seconds(5)
    )
}

public enum LaneSpawnFailure: Error, Equatable, Sendable {
    case setup(String, Int32)
    case spawn(Int32)
}

/// One lane process. It runs in its own process group with standard input
/// from `/dev/null`, standard output and error on pipes only the broker reads,
/// a fixed working directory and environment, and every other descriptor
/// closed. The relay, the waiter and any cancellation run on dedicated
/// threads, never on a Swift concurrency pool thread.
/// The process-observation calls, behind seams so tests can make each one
/// fail. Production uses `LaneSystem.real`.
enum ProcessState: Sendable {
    case running
    case zombie
    case gone
    case unknown
}

struct LaneSystem: Sendable {
    /// Waits for the exit without reaping (WNOWAIT). 0, or the errno.
    var observeExit: @Sendable (pid_t) -> Int32
    /// Reaps the process: its wait status, or nil if that failed.
    var reap: @Sendable (pid_t) -> Int32?
    /// read(2): the count, and the errno when the count is negative.
    var read: @Sendable (Int32, UnsafeMutableRawPointer, Int) -> (Int, Int32)
    var members: @Sendable (pid_t) -> [pid_t]?
    var state: @Sendable (pid_t) -> ProcessState
    /// Called between deciding to signal and signalling.
    var beforeSignal: (@Sendable (Int32) -> Void)?

    static let real = LaneSystem(
        observeExit: { pid in
            var info = siginfo_t()
            while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) != 0 {
                if errno != EINTR { return errno }
            }
            return 0
        },
        reap: { pid in
            var status: Int32 = 0
            while true {
                let result = waitpid(pid, &status, 0)
                if result == pid { return status }
                if result < 0 && errno == EINTR { continue }
                return nil
            }
        },
        read: { fd, buffer, count in
            let got = Darwin.read(fd, buffer, count)
            return (got, got < 0 ? errno : 0)
        },
        members: LaneRun.groupMembers,
        state: LaneRun.processState,
        beforeSignal: nil
    )
}

public final class LaneRun: @unchecked Sendable {
    public let pid: pid_t
    private let limits: LaneLimits
    private let system: LaneSystem
    private let onEvent: @Sendable (LaneOutputEvent) -> Void
    private let condition = NSCondition()
    // Guarded by `condition`.
    private var exitObserved = false
    /// Set once the waiter is about to reap; no signal is sent after it.
    private var reaping = false
    /// Signals decided but not yet sent; the waiter reaps only at zero.
    private var signalling = 0
    private var relayFinished = false
    private var relayFailed = false
    private var reports: [LaneReport] = []
    private var outputBytes = 0
    private var overflowed = false
    private var cancelReason: CancelReason?
    private var signalsSent: [Int32] = []
    private var result: LaneRunResult?

    private init(pid: pid_t, limits: LaneLimits, system: LaneSystem, onEvent: @escaping @Sendable (LaneOutputEvent) -> Void) {
        self.pid = pid
        self.limits = limits
        self.system = system
        self.onEvent = onEvent
    }

    /// Starts the lane. `environment` is passed exactly; nothing is inherited.
    public static func start(
        executable: String,
        arguments: [String],
        environment: [String: String],
        workingDirectory: String,
        limits: LaneLimits,
        onEvent: @escaping @Sendable (LaneOutputEvent) -> Void
    ) throws -> LaneRun {
        try start(executable: executable, arguments: arguments, environment: environment,
                  workingDirectory: workingDirectory, limits: limits, system: .real, onEvent: onEvent)
    }

    static func start(
        executable: String,
        arguments: [String],
        environment: [String: String],
        workingDirectory: String,
        limits: LaneLimits,
        system: LaneSystem,
        onEvent: @escaping @Sendable (LaneOutputEvent) -> Void
    ) throws -> LaneRun {
        var out: [Int32] = [-1, -1]
        var err: [Int32] = [-1, -1]
        guard pipe(&out) == 0 else { throw LaneSpawnFailure.setup("pipe", errno) }
        guard pipe(&err) == 0 else {
            let code = errno
            close(out[0]); close(out[1])
            throw LaneSpawnFailure.setup("pipe", code)
        }
        defer { close(out[1]); close(err[1]) }
        var keepRead = false
        defer { if !keepRead { close(out[0]); close(err[0]) } }
        for fd in [out[0], out[1], err[0], err[1]] {
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw LaneSpawnFailure.setup("cloexec", errno) }
        }

        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw LaneSpawnFailure.setup("actions", errno) }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw LaneSpawnFailure.setup("attributes", errno) }
        defer { posix_spawnattr_destroy(&attributes) }
        // With POSIX_SPAWN_CLOEXEC_DEFAULT only the descriptors these actions
        // name survive the exec: 0, 1 and 2.
        guard posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, out[1], 1) == 0,
              posix_spawn_file_actions_adddup2(&actions, err[1], 2) == 0,
              posix_spawn_file_actions_addchdir_np(&actions, workingDirectory) == 0 else {
            throw LaneSpawnFailure.setup("file actions", errno)
        }
        var mask = sigset_t()
        var defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL)
        sigdelset(&defaults, SIGSTOP)
        let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
        guard posix_spawnattr_setflags(&attributes, flags) == 0,
              posix_spawnattr_setpgroup(&attributes, 0) == 0,
              posix_spawnattr_setsigmask(&attributes, &mask) == 0,
              posix_spawnattr_setsigdefault(&attributes, &defaults) == 0 else {
            throw LaneSpawnFailure.setup("attributes", errno)
        }

        let argv = ([executable] + arguments).map { strdup($0) }
        let envp = environment.sorted { $0.key < $1.key }.map { strdup($0.key + "=" + $0.value) }
        defer { (argv + envp).forEach { free($0) } }
        guard !argv.contains(nil), !envp.contains(nil) else { throw LaneSpawnFailure.setup("strings", ENOMEM) }
        var argvList: [UnsafeMutablePointer<CChar>?] = argv + [nil]
        var envList: [UnsafeMutablePointer<CChar>?] = envp + [nil]
        var pid: pid_t = 0
        let status = posix_spawn(&pid, executable, &actions, &attributes, &argvList, &envList)
        guard status == 0 else { throw LaneSpawnFailure.spawn(status) }

        let run = LaneRun(pid: pid, limits: limits, system: system, onEvent: onEvent)
        keepRead = true
        let stdoutFD = out[0]
        let stderrFD = err[0]
        Self.thread("lane-relay") { run.relay(stdout: stdoutFD, stderr: stderrFD) }
        Self.thread("lane-waiter") { run.awaitExit() }
        return run
    }

    private static func thread(_ name: String, _ body: @escaping @Sendable () -> Void) {
        let thread = Thread(block: body)
        thread.name = name
        thread.start()
    }

    // MARK: Cancellation

    /// Asks the lane to stop: SIGINT to its group, then SIGTERM after the
    /// interrupt grace, then SIGKILL after the terminate grace. Idempotent;
    /// the first reason wins. Returns at once.
    public func cancel(_ reason: CancelReason) {
        condition.lock()
        let first = cancelReason == nil && !exitObserved
        if cancelReason == nil { cancelReason = reason }
        condition.unlock()
        guard first else { return }
        Self.thread("lane-cancel") { self.escalate() }
    }

    /// Each signal is decided and counted under the lock, and the waiter
    /// reaps only once no signal is in flight, so a signal always reaches the
    /// lane's own (possibly exited, still unreaped) group, never a reused id.
    private func escalate() {
        for (signal, grace) in [(SIGINT, limits.interruptGrace), (SIGTERM, limits.terminateGrace), (SIGKILL, Duration.zero)] {
            condition.lock()
            if exitObserved || reaping { condition.unlock(); return }
            signalling += 1
            signalsSent.append(signal)
            condition.unlock()
            system.beforeSignal?(signal)
            _ = kill(-pid, signal)
            condition.lock()
            signalling -= 1
            condition.broadcast()
            if signal == SIGKILL { condition.unlock(); return }
            let deadline = Date().addingTimeInterval(grace.seconds)
            while !exitObserved && condition.wait(until: deadline) {}
            let exited = exitObserved
            condition.unlock()
            if exited { return }
        }
    }

    // MARK: Waiting

    private func awaitExit() {
        // Observe the exit without reaping, so neither the pid nor the group
        // id can be reused while strays are cleared and signals drain.
        let observed = system.observeExit(pid)
        condition.lock()
        exitObserved = true
        condition.broadcast()
        condition.unlock()
        guard observed == 0 else {
            // Never reap or signal what could not be observed.
            publish(.unknown("exit not observed (errno \(observed))"), strays: (0, false))
            return
        }
        let strays = clearStrays()
        condition.lock()
        reaping = true
        while signalling > 0 { condition.wait() }
        condition.unlock()
        let termination = system.reap(pid).map(LaneTermination.init(waitStatus:)) ?? .unknown("reap failed")
        publish(termination, strays: strays)
    }

    private func publish(_ termination: LaneTermination, strays: (count: Int, cleared: Bool)) {
        // The relay ends when every writer is gone; strays were the only
        // other writers, so bound the wait and record a miss.
        condition.lock()
        let deadline = Date().addingTimeInterval(limits.settle.seconds)
        while !relayFinished && condition.wait(until: deadline) {}
        let known: Bool
        if case .unknown = termination { known = false } else { known = true }
        result = LaneRunResult(
            termination: termination, reports: reports, outputBytes: outputBytes, overflowed: overflowed,
            cancelReason: cancelReason, signalsSent: signalsSent, strayProcesses: strays.count,
            groupCleared: known && strays.cleared && relayFinished && !relayFailed
        )
        condition.broadcast()
        condition.unlock()
    }

    /// Other members of the lane's group, SIGKILLed and confirmed gone. The
    /// lane itself is still unreaped, so the group id is still its own.
    private func clearStrays() -> (count: Int, cleared: Bool) {
        // A listing must show the unreaped leader itself: the kernel answers
        // a lookup it cannot match with an empty success.
        guard let initial = system.members(pid), initial.contains(pid) else { return (0, false) }
        let strays = initial.filter { $0 != pid }
        guard !strays.isEmpty else { return (0, true) }
        condition.lock()
        signalsSent.append(SIGKILL)
        condition.unlock()
        _ = kill(-pid, SIGKILL)
        let deadline = Date().addingTimeInterval(limits.settle.seconds)
        while Date() < deadline {
            guard let members = system.members(pid), members.contains(pid) else { return (strays.count, false) }
            var remaining = false
            for member in members where member != pid {
                switch system.state(member) {
                // Killed strays are zombies until their parent (or launchd)
                // reaps them.
                case .zombie, .gone: continue
                case .running: remaining = true
                case .unknown: return (strays.count, false)
                }
            }
            if !remaining { return (strays.count, true) }
            usleep(10_000)
        }
        return (strays.count, false)
    }

    /// The members of a process group, or nil when the lookup failed.
    static func groupMembers(_ group: pid_t) -> [pid_t]? {
        var capacity = 64
        while capacity <= 1 << 16 {
            var pids = [pid_t](repeating: 0, count: capacity)
            // The libproc wrapper returns 0 both for an empty result and for a
            // failed call (it maps the syscall's -1 to 0, leaving errno set),
            // so errno is cleared first to tell them apart.
            errno = 0
            let returned = pids.withUnsafeMutableBytes {
                proc_listpids(UInt32(PROC_PGRP_ONLY), UInt32(group), $0.baseAddress, Int32($0.count))
            }
            let code = errno
            switch interpretGroupListing(returned: returned, errno: code, buffer: pids) {
            case .members(let members): return members
            case .bufferFull: capacity *= 4
            case .failed: return nil
            }
        }
        return nil
    }

    enum GroupListing: Equatable {
        case members([pid_t])
        /// The buffer may have been too small: retry with a larger one.
        case bufferFull
        case failed(String)
    }

    /// Converts proc_listpids's result (a byte count) into members. Zero is
    /// an empty group only when errno stayed 0; a count that is negative, not
    /// a whole number of pids, or larger than the buffer is a failure.
    static func interpretGroupListing(returned: Int32, errno code: Int32, buffer: [pid_t]) -> GroupListing {
        let size = MemoryLayout<pid_t>.size
        if returned < 0 { return .failed("negative count \(returned)") }
        if returned == 0 { return code == 0 ? .members([]) : .failed("errno \(code)") }
        let bytes = Int(returned)
        guard bytes % size == 0 else { return .failed("byte count \(bytes) is not a whole number of pids") }
        guard bytes <= buffer.count * size else { return .failed("byte count \(bytes) past the buffer") }
        let count = bytes / size
        if count == buffer.count { return .bufferFull }
        return .members(buffer.prefix(count).filter { $0 > 0 })
    }

    /// Confirmed states only, from the kernel's process table (sysctl
    /// kern.proc.pid, which still describes zombies; proc_pidinfo does not).
    /// No entry is `gone`; a failed query is `unknown`.
    static func processState(_ pid: pid_t) -> ProcessState {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 else { return .unknown }
        if size == 0 { return .gone }
        guard size == MemoryLayout<kinfo_proc>.stride, info.kp_proc.p_pid == pid else { return .unknown }
        return info.kp_proc.p_stat == SZOMB ? .zombie : .running
    }

    /// The result once the lane was reaped, its strays cleared and the relay
    /// settled; nil if that has not happened within `timeout`. Blocks the
    /// calling thread: call it from a dedicated thread, never from async code.
    public func waitForResult(timeout: Duration) -> LaneRunResult? {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(timeout.seconds)
        while result == nil && condition.wait(until: deadline) {}
        return result
    }

    // MARK: Relay

    private func relay(stdout: Int32, stderr: Int32) {
        var open: [(fd: Int32, stream: LaneStream, line: PendingLine)] = [(stdout, .stdout, PendingLine()), (stderr, .stderr, PendingLine())]
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        var failed = false
        while !open.isEmpty && !failed {
            var fds = open.map { pollfd(fd: $0.0, events: Int16(POLLIN), revents: 0) }
            let ready = poll(&fds, nfds_t(fds.count), -1)
            if ready < 0 {
                if errno == EINTR { continue }
                failed = true
                break
            }
            var index = 0
            while index < open.count {
                guard fds[index].revents != 0 else { index += 1; continue }
                let fd = open[index].fd
                let (got, code) = buffer.withUnsafeMutableBytes { system.read(fd, $0.baseAddress!, $0.count) }
                if got < 0 && code == EINTR { index += 1; continue }
                guard let got = IOCount.checked(got, offered: buffer.count) else {
                    // A read error (or an impossible count) is not an end of file.
                    failed = true
                    break
                }
                if got == 0 {
                    if !open[index].line.bytes.isEmpty { flush(open[index].stream, &open[index].line, truncated: false) }
                    close(open[index].fd)
                    open.remove(at: index)
                    fds.remove(at: index)
                    continue
                }
                if account(got) {
                    split(buffer[..<got], into: &open[index].line, stream: open[index].stream)
                }
                index += 1
            }
        }
        for entry in open { close(entry.fd) }
        condition.lock()
        relayFailed = failed
        relayFinished = true
        condition.broadcast()
        condition.unlock()
    }

    /// Counts bytes against the cap. Past it, output is discarded, the
    /// overflow is reported once and the lane is cancelled.
    private func account(_ count: Int) -> Bool {
        condition.lock()
        let wasOver = overflowed
        outputBytes += count
        if outputBytes > limits.outputBytes { overflowed = true }
        let nowOver = overflowed
        condition.unlock()
        if nowOver && !wasOver {
            // Cancel first: a stalled callback must not delay it.
            cancel(.overflow)
            onEvent(.overflow)
        }
        return !nowOver
    }

    /// A line being assembled. `continuation` marks the tail of a line whose
    /// earlier chunks were already delivered, so it is never read as a report.
    struct PendingLine {
        var bytes: [UInt8] = []
        var continuation = false
    }

    private func split(_ bytes: ArraySlice<UInt8>, into pending: inout PendingLine, stream: LaneStream) {
        for byte in bytes {
            if byte == UInt8(ascii: "\n") {
                flush(stream, &pending, truncated: false)
            } else {
                pending.bytes.append(byte)
                if pending.bytes.count == limits.lineBytes { flush(stream, &pending, truncated: true) }
            }
        }
    }

    private func flush(_ stream: LaneStream, _ pending: inout PendingLine, truncated: Bool) {
        deliver(stream, pending.bytes, truncated: truncated, continuation: pending.continuation)
        pending.bytes.removeAll(keepingCapacity: true)
        pending.continuation = truncated
    }

    private func deliver(_ stream: LaneStream, _ line: [UInt8], truncated: Bool, continuation: Bool) {
        if stream == .stdout && !truncated && !continuation, let report = LaneReport.parse(line) {
            // Cleanup failures decide the safety stop, so they are kept even
            // past the ordinary cap.
            let cleanupFailure = report.status == "fail"
                && (report.caseID == "root-cleanup" || report.caseID == "installed-products")
            condition.lock()
            if reports.count < limits.maximumReports || cleanupFailure { reports.append(report) }
            condition.unlock()
        }
        onEvent(.line(stream, line, truncated: truncated))
    }
}

extension Duration {
    var seconds: TimeInterval {
        let (whole, fraction) = components
        return TimeInterval(whole) + TimeInterval(fraction) / 1e18
    }
}
