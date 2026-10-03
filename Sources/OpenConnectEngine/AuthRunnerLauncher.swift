import Darwin
import EngineRunnerProtocol
import Foundation
import RunnerTrust

enum AuthRunnerLaunchError: Error {
    case launchFailed
    case runnerUntrusted
}

/// The app's sole launch site. Trust is checked on the unreaped child before
/// the connection exposes any operation that writes to its socket.
struct AuthRunnerLauncher: Sendable {
    private let executable: URL?
    private let verifier: RunnerVerifier?
    private let didSpawn: (@Sendable (pid_t) -> Void)?
    private let streamClock: @Sendable () -> ContinuousClock.Instant
    private let afterInitialWrite: (@Sendable () async -> Void)?

    init() { executable = nil; verifier = nil; didSpawn = nil; streamClock = { .now }; afterInitialWrite = nil }

    /// Tests supply a concrete pinned verifier, never a trust bypass.
    init(executable: URL, verifier: RunnerVerifier, didSpawn: (@Sendable (pid_t) -> Void)? = nil,
         streamClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
         afterInitialWrite: (@Sendable () async -> Void)? = nil) {
        self.executable = executable
        self.verifier = verifier
        self.didSpawn = didSpawn
        self.streamClock = streamClock
        self.afterInitialWrite = afterInitialWrite
    }

    func launch() async throws -> AuthRunnerConnection {
        let url = executable ?? Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers")
            .appendingPathComponent(EngineRunnerProtocolContract.executableName)
        let trust: RunnerVerifier
        do { trust = try verifier ?? RunnerVerifier.installed() }
        catch { throw AuthRunnerLaunchError.runnerUntrusted }
        var sockets: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else {
            throw AuthRunnerLaunchError.launchFailed
        }
        var parent = sockets[0]
        var child = sockets[1]
        // Move both originals above the child's fixed socket and stdio slots,
        // so action ordering cannot accidentally close the fixed socket.
        if parent <= 3 {
            let moved = fcntl(parent, F_DUPFD_CLOEXEC, 6)
            close(parent); parent = moved
        }
        if child <= 3 {
            let moved = fcntl(child, F_DUPFD_CLOEXEC, 6)
            close(child); child = moved
        }
        guard parent >= 0, child >= 0 else {
            if parent >= 0 { close(parent) }
            if child >= 0 { close(child) }
            throw AuthRunnerLaunchError.launchFailed
        }
        var ownsParent = true
        defer { close(child); if ownsParent { close(parent) } }
        guard fcntl(parent, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(child, F_SETFD, FD_CLOEXEC) == 0 else {
            throw AuthRunnerLaunchError.launchFailed
        }
        var timeout = timeval(tv_sec: 2, tv_usec: 0)
        var on: Int32 = 1
        guard setsockopt(parent, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0,
              setsockopt(parent, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw AuthRunnerLaunchError.launchFailed
        }
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw AuthRunnerLaunchError.launchFailed }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw AuthRunnerLaunchError.launchFailed }
        defer { posix_spawnattr_destroy(&attributes) }
        for fd in Int32(0)...2 {
            guard posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0) == 0 else {
                throw AuthRunnerLaunchError.launchFailed
            }
        }
        guard posix_spawn_file_actions_adddup2(&actions, child, 3) == 0,
              posix_spawn_file_actions_addinherit_np(&actions, 3) == 0,
              posix_spawn_file_actions_addclose(&actions, child) == 0,
              posix_spawn_file_actions_addclose(&actions, parent) == 0 else {
            throw AuthRunnerLaunchError.launchFailed
        }
        var mask = sigset_t()
        var defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL)
        sigdelset(&defaults, SIGSTOP)
        let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
        guard posix_spawnattr_setflags(&attributes, flags) == 0,
              posix_spawnattr_setsigmask(&attributes, &mask) == 0,
              posix_spawnattr_setsigdefault(&attributes, &defaults) == 0 else {
            throw AuthRunnerLaunchError.launchFailed
        }
        let path = strdup(url.path)
        let mode = strdup(EngineRunnerProtocolContract.authModeArgument)
        defer { free(path); free(mode) }
        guard let path, let mode else { throw AuthRunnerLaunchError.launchFailed }
        var args: [UnsafeMutablePointer<CChar>?] = [path, mode, nil]
        var environment: [UnsafeMutablePointer<CChar>?] = [nil]
        var pid: pid_t = 0
        let result = posix_spawn(&pid, path, &actions, &attributes, &args, &environment)
        guard result == 0 else { throw AuthRunnerLaunchError.launchFailed }
        didSpawn?(pid)
        let connection = AuthRunnerConnection(processID: pid, descriptor: parent, streamClock: streamClock,
                                              afterInitialWrite: afterInitialWrite)
        ownsParent = false
        do { try trust.verifyRunningProcess(pid) }
        catch {
            await connection.finish(killImmediately: true)
            throw AuthRunnerLaunchError.runnerUntrusted
        }
        connection.beginReading()
        return connection
    }

    func diagnosticBudget() -> RunnerStreamBudget {
        RunnerStreamBudget(framesPerSecond: EngineRunnerProtocolContract.diagnosticFramesPerSecond,
                           burst: EngineRunnerProtocolContract.diagnosticBurst, now: streamClock)
    }
}
