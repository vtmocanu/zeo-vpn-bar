import Darwin
import Foundation

public enum ToolFailure: Error, Equatable, Sendable {
    case spawn(String, Int32)
    case timedOut(String)
    case oversize(String)
    case read(String, Int32)
    /// The tool left other processes in its group; they were killed.
    case strays(String, Int)
    /// Whether the tool and its group are gone could not be confirmed. No
    /// signal is sent once this is so; the snapshot fails (restoration
    /// unknown).
    case unknown(String, String)
}

/// The process calls ToolCommand makes after the spawn, behind a seam so
/// tests can make each one fail. Production uses `ToolSystem.real`.
struct ToolSystem: Sendable {
    enum Observation: Equatable, Sendable {
        case exited
        case running
        case failed(Int32)
    }

    /// Whether the child exited, without reaping it (WNOWAIT) or blocking.
    var observe: @Sendable (pid_t) -> Observation
    var members: @Sendable (pid_t) -> [pid_t]?
    var state: @Sendable (pid_t) -> ProcessState
    /// Reaps an exited child without blocking: its wait status, or nil.
    var reap: @Sendable (pid_t) -> Int32?
    var signalGroup: @Sendable (pid_t, Int32) -> Void

    static let real = ToolSystem(
        observe: { pid in
            while true {
                var info = siginfo_t()
                if waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT | WNOHANG) == 0 {
                    // With WNOHANG and nothing to report, si_pid stays 0.
                    return info.si_pid == pid ? .exited : .running
                }
                if errno != EINTR { return .failed(errno) }
            }
        },
        members: LaneRun.groupMembers,
        state: LaneRun.processState,
        reap: { pid in
            var status: Int32 = 0
            while true {
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid { return status }
                if result < 0 && errno == EINTR { continue }
                return nil
            }
        },
        signalGroup: { pid, signal in _ = kill(-pid, signal) }
    )
}

public struct ToolOutput: Equatable, Sendable {
    public let status: LaneTermination
    public let stdout: [UInt8]
}

/// Runs one fixed system tool for a snapshot: an absolute path, fixed
/// arguments, an empty environment, standard input and error on `/dev/null`,
/// no other descriptor, bounded output and a deadline. Synchronous: call it
/// from a dedicated thread, never from async code.
public enum ToolCommand {
    public static func run(_ path: String, _ arguments: [String], timeout: Duration = .seconds(5),
                           maximumBytes: Int = 4 * 1024 * 1024) throws -> ToolOutput {
        try run(path, arguments, timeout: timeout, maximumBytes: maximumBytes, system: .real)
    }

    /// How long the tool and its group get to be seen gone after the output
    /// ends or a SIGKILL.
    static let settle = Duration.seconds(1)

    static func run(_ path: String, _ arguments: [String], timeout: Duration, maximumBytes: Int,
                    system: ToolSystem) throws -> ToolOutput {
        var out: [Int32] = [-1, -1]
        guard pipe(&out) == 0 else { throw ToolFailure.spawn(path, errno) }
        defer { close(out[0]) }
        var writeOpen = true
        defer { if writeOpen { close(out[1]) } }
        for fd in out { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }

        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw ToolFailure.spawn(path, errno) }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw ToolFailure.spawn(path, errno) }
        defer { posix_spawnattr_destroy(&attributes) }
        guard posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, out[1], 1) == 0,
              posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) == 0 else {
            throw ToolFailure.spawn(path, errno)
        }
        var mask = sigset_t()
        var defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL)
        sigdelset(&defaults, SIGSTOP)
        let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
        guard posix_spawnattr_setflags(&attributes, flags) == 0, posix_spawnattr_setpgroup(&attributes, 0) == 0,
              posix_spawnattr_setsigmask(&attributes, &mask) == 0,
              posix_spawnattr_setsigdefault(&attributes, &defaults) == 0 else {
            throw ToolFailure.spawn(path, errno)
        }
        let argv = ([path] + arguments).map { strdup($0) }
        defer { argv.forEach { free($0) } }
        var argvList: [UnsafeMutablePointer<CChar>?] = argv + [nil]
        var envList: [UnsafeMutablePointer<CChar>?] = [nil]
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, path, &actions, &attributes, &argvList, &envList)
        guard spawned == 0 else { throw ToolFailure.spawn(path, spawned) }
        close(out[1])
        writeOpen = false

        var failure: ToolFailure?
        var bytes: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        let deadline = ContinuousClock.now.advanced(by: timeout)
        while failure == nil {
            let remaining = deadline - ContinuousClock.now
            guard remaining > .zero else { failure = .timedOut(path); break }
            var fd = pollfd(fd: out[0], events: Int16(POLLIN), revents: 0)
            let millis = Int32(min(Double(Int32.max), max(1, remaining.seconds * 1000)))
            let ready = poll(&fd, 1, millis)
            if ready < 0 { if errno == EINTR { continue }; failure = .read(path, errno); break }
            if ready == 0 { continue }
            let got = buffer.withUnsafeMutableBytes { read(out[0], $0.baseAddress, $0.count) }
            if got < 0 && errno == EINTR { continue }
            guard let got = IOCount.checked(got, offered: buffer.count) else { failure = .read(path, errno); break }
            if got == 0 { break }
            bytes += buffer[..<got]
            if bytes.count > maximumBytes { failure = .oversize(path) }
        }
        let status = try finish(pid, path: path, deadline: deadline, failure: &failure, system: system)
        if let failure { throw failure }
        return ToolOutput(status: status, stdout: bytes)
    }

    /// Ends the tool as LaneRun ends a lane. End of output is not proof that
    /// the tool exited, so the exit is observed without reaping; while the
    /// unreaped leader anchors the group id, the group may be signalled and
    /// its strays cleared and confirmed gone; then the leader is reaped. Once
    /// an observation fails, ownership is unknown: nothing more is signalled
    /// and `unknown` is thrown.
    static func finish(_ pid: pid_t, path: String, deadline: ContinuousClock.Instant, failure: inout ToolFailure?,
                       system: ToolSystem) throws -> LaneTermination {
        if failure != nil { system.signalGroup(pid, SIGKILL) }
        var killed = failure != nil
        var limit = max(deadline, ContinuousClock.now.advanced(by: settle))
        observing: while true {
            switch system.observe(pid) {
            case .exited:
                break observing
            case .failed(let code):
                throw ToolFailure.unknown(path, "exit not observed (errno \(code))")
            case .running:
                if ContinuousClock.now < limit { usleep(5_000); continue }
                if killed { throw ToolFailure.unknown(path, "still running after SIGKILL") }
                // Still unreaped, so the group id is still the tool's own.
                system.signalGroup(pid, SIGKILL)
                killed = true
                if failure == nil { failure = .timedOut(path) }
                limit = ContinuousClock.now.advanced(by: settle)
            }
        }
        // The listing must show the unreaped leader: the kernel answers a
        // lookup it cannot match with an empty success.
        guard let members = system.members(pid), members.contains(pid) else {
            throw ToolFailure.unknown(path, "group not listed")
        }
        let strays = members.filter { $0 != pid }
        if !strays.isEmpty {
            system.signalGroup(pid, SIGKILL)
            let until = ContinuousClock.now.advanced(by: settle)
            while true {
                guard let current = system.members(pid), current.contains(pid) else {
                    throw ToolFailure.unknown(path, "group not listed")
                }
                var remaining = false
                for member in current where member != pid {
                    switch system.state(member) {
                    case .gone, .zombie: continue
                    case .running: remaining = true
                    case .unknown: throw ToolFailure.unknown(path, "stray \(member) not inspectable")
                    }
                }
                if !remaining { break }
                guard ContinuousClock.now < until else { throw ToolFailure.unknown(path, "strays still running") }
                usleep(5_000)
            }
            if failure == nil { failure = .strays(path, strays.count) }
        }
        guard let status = system.reap(pid) else { throw ToolFailure.unknown(path, "reap failed") }
        return LaneTermination(waitStatus: status)
    }
}
