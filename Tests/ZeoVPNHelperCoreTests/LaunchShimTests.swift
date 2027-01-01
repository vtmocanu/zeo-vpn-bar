import Darwin
import EngineRunnerProtocol
import Foundation
import Testing
import ZeoVPNHelperLaunch

/// The launch shim as the desktop user. Nothing here can drop privileges, so
/// the drop itself, the runner load and the sweep's signal are proven only in
/// the privileged local lane; these tests prove the child's setup and that
/// every failure ends the child with its fixed status before any program
/// loads. No test here sends a signal to every process.
/// Whether this test process runs under ThreadSanitizer, where every
/// exit-test child aborts before its body runs (measured).
private let threadSanitizerIsActive = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__tsan_init") != nil

/// Serialized: a fork under ThreadSanitizer while a sibling test holds the
/// Objective-C runtime lock deadlocks the process (sampled).
@Suite("Helper launch shim, unprivileged", .serialized)
struct LaunchShimTests {
    /// Waits for `child` and returns its exit status, or nil if it died by
    /// a signal.
    private func exitStatus(_ child: pid_t) -> Int32? {
        var status: Int32 = 0
        while waitpid(child, &status, 0) < 0 {
            guard errno == EINTR else { return nil }
        }
        guard status & 0x7F == 0 else { return nil }
        return (status >> 8) & 0xFF
    }

    private func pipeDescriptors() throws -> (read: Int32, write: Int32) {
        var descriptors: [Int32] = [0, 0]
        try #require(pipe(&descriptors) == 0)
        return (descriptors[0], descriptors[1])
    }

    @Test
    func theFixedNumbersMatchTheRunnerContract() {
        #expect(Int32(ZEOVPN_RUNNER_SOCKET_DESCRIPTOR) == EngineRunnerProtocolContract.socketDescriptor)
        #expect(Int32(ZEOVPN_RUNNER_TUNNEL_DESCRIPTOR) == EngineRunnerProtocolContract.tunnelDescriptor)
        #expect(Int32(ZEOVPN_RUNNER_IDENTITY_DESCRIPTOR) == EngineRunnerProtocolContract.identityDescriptor)
        #expect(ZEOVPN_ENGINE_ID_FIRST == 34_000)
        #expect(ZEOVPN_ENGINE_ID_LAST == 34_127)
    }

    /// Three moves: one from an unrelated number, one whose source already
    /// sits at its target, and one crossing another move's target.
    @Test
    func theChildSetupPlacesEveryDescriptorAndClosesTheRest() throws {
        let top = getdtablesize()
        try #require(top > 64)
        let targets = [top - 12, top - 11, top - 10]
        let first = try pipeDescriptors()
        let second = try pipeDescriptors()
        let third = try pipeDescriptors()
        defer {
            for descriptor in [first.read, first.write, second.read, second.write, third.read, third.write] + targets {
                close(descriptor)
            }
        }
        // The second source already sits at its own target; the third sits at
        // the first move's target.
        try #require(dup2(second.read, targets[1]) == targets[1])
        try #require(dup2(third.read, targets[0]) == targets[0])
        let moves = [
            zeovpn_descriptor_move(source: first.read, target: targets[0]),
            zeovpn_descriptor_move(source: targets[1], target: targets[1]),
            zeovpn_descriptor_move(source: targets[0], target: targets[2]),
        ]
        // The third source is `targets[0]` before the first move replaces it.
        let child = moves.withUnsafeBufferPointer { zeovpn_probe_child_setup($0.baseAddress, Int32($0.count)) }
        try #require(child > 0)
        #expect(exitStatus(child) == 0)
    }

    /// Invalid moves are refused before any child exists. Every source is
    /// its own target, so even a regression that ran them would move nothing
    /// onto the standard streams.
    @Test
    func invalidMovesAreRefusedWithoutAChild() throws {
        let first = try pipeDescriptors()
        let second = try pipeDescriptors(), third = try pipeDescriptors()
        defer { [first.read, first.write, second.read, second.write, third.read, third.write].forEach { close($0) } }
        let own = [first.read, first.write, second.read, second.write, third.read]
        let cases: [(moves: [zeovpn_descriptor_move], count: Int32)] = [
            ([zeovpn_descriptor_move(source: 2, target: 2)], 1),
            ([zeovpn_descriptor_move(source: -1, target: own[0])], 1),
            ([zeovpn_descriptor_move(source: own[0], target: own[0]), zeovpn_descriptor_move(source: own[0], target: own[0])], 2),
            (own.map { zeovpn_descriptor_move(source: $0, target: $0) }, Int32(ZEOVPN_MAXIMUM_MOVES) + 1),
            ([zeovpn_descriptor_move(source: own[0], target: own[0])], -1),
        ]
        for (moves, count) in cases {
            errno = 0
            let result = moves.withUnsafeBufferPointer { zeovpn_probe_child_setup($0.baseAddress, count) }
            #expect(result == -1)
            #expect(errno == EINVAL)
        }
        errno = 0
        #expect(zeovpn_probe_child_setup(nil, 1) == -1)
        #expect(errno == EINVAL)
    }

    /// Targets at the two lowest free numbers: each source must be copied
    /// above the highest target, or a copy lands on a target and is closed.
    /// Run in its own process, where no other test can take the free
    /// numbers between choosing them and the probe's fork.
    @Test(.disabled(if: threadSanitizerIsActive, "exit-test children abort under ThreadSanitizer"))
    func targetsAtTheLowestFreeNumbersArePlaced() async {
        await #expect(processExitsWith: .success) {
            var source: [Int32] = [0, 0]
            var other: [Int32] = [0, 0]
            guard pipe(&source) == 0, pipe(&other) == 0 else { exit(2) }
            let taken = [dup(source[0]), dup(source[0])]
            guard taken.allSatisfy({ $0 > 2 }), taken[1] > taken[0] else { exit(3) }
            taken.forEach { close($0) }
            let moves = [
                zeovpn_descriptor_move(source: source[0], target: taken[0]),
                zeovpn_descriptor_move(source: other[0], target: taken[1]),
            ]
            let child = moves.withUnsafeBufferPointer { zeovpn_probe_child_setup($0.baseAddress, Int32($0.count)) }
            guard child > 0 else { exit(4) }
            var status: Int32 = 0
            guard waitpid(child, &status, 0) == child else { exit(5) }
            exit(status == 0 ? 0 : 6)
        }
    }

    enum Extra: CaseIterable { case none, identity, channel, both }

    /// The launch's own move table: socket to 3, tunnel to 4, identity to 5,
    /// channel to 6, and nothing left at a number that is not used. Both of
    /// the last two are refused before any child exists.
    @Test(arguments: Extra.allCases)
    func theTunnelMoveTablePlacesTheRunnersDescriptors(extra: Extra) throws {
        let socket = try pipeDescriptors()
        let tunnel = try pipeDescriptors()
        let identity = try pipeDescriptors(), channel = try pipeDescriptors()
        defer { [socket, tunnel, identity, channel].flatMap { [$0.read, $0.write] }.forEach { close($0) } }
        let child = "/usr/bin/true".withCString { path in
            var launch = zeovpn_tunnel_launch(
                executable_path: path, argument_zero: path, mode_argument: path,
                uid: uid_t(ZEOVPN_ENGINE_ID_FIRST), gid: gid_t(ZEOVPN_ENGINE_ID_FIRST),
                socket_descriptor: socket.read, tunnel_descriptor: tunnel.write,
                identity_descriptor: extra == .identity || extra == .both ? identity.read : -1,
                channel_descriptor: extra == .channel || extra == .both ? channel.read : -1
            )
            errno = 0
            return zeovpn_probe_tunnel_setup(&launch)
        }
        guard extra != .both else {
            #expect(child == -1 && errno == EINVAL)
            return
        }
        try #require(child > 0)
        #expect(exitStatus(child) == 0)
    }

    /// The table refuses what the launch refuses, before any child exists.
    @Test
    func theTunnelProbeRefusesAnInvalidRequest() {
        for (socket, tunnel, uid) in [(Int32(0), Int32(-1), uid_t(ZEOVPN_ENGINE_ID_FIRST)), (0, 1, uid_t(501))] {
            errno = 0
            let child = "/usr/bin/true".withCString { path in
                var launch = zeovpn_tunnel_launch(
                    executable_path: path, argument_zero: path, mode_argument: path,
                    uid: uid, gid: gid_t(ZEOVPN_ENGINE_ID_FIRST),
                    socket_descriptor: socket, tunnel_descriptor: tunnel, identity_descriptor: -1, channel_descriptor: -1
                )
                return zeovpn_probe_tunnel_setup(&launch)
            }
            #expect(child == -1)
            #expect(errno == EINVAL)
        }
    }

    /// A parent that ignores SIGPIPE still gives the child default
    /// dispositions and an empty mask, and gets its own mask back after each
    /// call. The known mask blocks everything but SIGUSR2, so a parent left
    /// with every signal blocked differs from it without unblocking anything
    /// a runtime thread keeps blocked.
    @Test
    func theChildResetsSignalsAndTheParentKeepsItsMask() throws {
        try #require(geteuid() != 0, "tests run as the desktop user")
        let source = try pipeDescriptors()
        defer { [source.read, source.write].forEach { close($0) } }
        var ignore = sigaction()
        ignore.__sigaction_u.__sa_handler = SIG_IGN
        var previousAction = sigaction()
        try #require(sigaction(SIGPIPE, &ignore, &previousAction) == 0)
        defer { sigaction(SIGPIPE, &previousAction, nil) }
        var known = sigset_t()
        sigfillset(&known)
        sigdelset(&known, SIGUSR2)
        var previousMask = sigset_t()
        try #require(pthread_sigmask(SIG_SETMASK, &known, &previousMask) == 0)
        defer { pthread_sigmask(SIG_SETMASK, &previousMask, nil) }
        var expected = sigset_t()
        pthread_sigmask(SIG_SETMASK, nil, &expected)

        let top = getdtablesize()
        let moves = [zeovpn_descriptor_move(source: source.read, target: top - 13)]
        let probe = moves.withUnsafeBufferPointer { zeovpn_probe_child_setup($0.baseAddress, Int32($0.count)) }
        var afterProbe = sigset_t()
        pthread_sigmask(SIG_SETMASK, nil, &afterProbe)
        try #require(probe > 0)
        #expect(exitStatus(probe) == 0)
        #expect(afterProbe == expected)

        let sweeper = zeovpn_launch_sweeper(uid_t(ZEOVPN_ENGINE_ID_FIRST), gid_t(ZEOVPN_ENGINE_ID_FIRST))
        var afterSweeper = sigset_t()
        pthread_sigmask(SIG_SETMASK, nil, &afterSweeper)
        try #require(sweeper > 0)
        #expect(exitStatus(sweeper) == Int32(ZEOVPN_CHILD_STATUS_GROUPS))
        #expect(afterSweeper == expected)
    }

    @Test
    func aLaunchWithAnInvalidDescriptorIsRefusedWithoutAChild() {
        errno = 0
        let child = "/usr/bin/true".withCString { path in
            var launch = zeovpn_tunnel_launch(
                executable_path: path, argument_zero: path, mode_argument: path,
                uid: uid_t(ZEOVPN_ENGINE_ID_FIRST), gid: gid_t(ZEOVPN_ENGINE_ID_FIRST),
                socket_descriptor: 0, tunnel_descriptor: -1, identity_descriptor: -1, channel_descriptor: -1
            )
            return zeovpn_launch_tunnel(&launch)
        }
        #expect(child == -1)
        #expect(errno == EINVAL)
    }

    /// A descriptor opened before the soft limit was lowered keeps its
    /// number above the new table size, and the child still closes it. Run
    /// in a separate process, since it lowers the process's own limit.
    @Test(.disabled(if: threadSanitizerIsActive, "exit-test children abort under ThreadSanitizer"))
    func aDescriptorAboveALoweredSoftLimitIsClosed() async {
        await #expect(processExitsWith: .success) {
            let high: Int32 = 2_000
            let source = open("/dev/null", O_RDONLY)
            guard source >= 0, dup2(source, high) == high else { exit(2) }
            var limit = rlimit()
            guard getrlimit(RLIMIT_NOFILE, &limit) == 0 else { exit(3) }
            limit.rlim_cur = 256
            guard setrlimit(RLIMIT_NOFILE, &limit) == 0, getdtablesize() <= high else { exit(4) }
            let child = zeovpn_probe_child_setup(nil, 0)
            guard child > 0 else { exit(5) }
            var status: Int32 = 0
            guard waitpid(child, &status, 0) == child else { exit(6) }
            exit(status == 0 ? 0 : 7)
        }
    }

    /// The program is loaded at exactly one place, inside the tunnel launch.
    @Test
    func theRunnerIsLoadedOnlyInsideTheTunnelLaunch() throws {
        let source = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ZeoVPNHelperLaunch/launch.c")
        let text = try String(contentsOf: source, encoding: .utf8)
        let loads = text.ranges(of: "execve(")
        try #require(loads.count == 1)
        let start = try #require(text.range(of: "pid_t zeovpn_launch_tunnel(const struct zeovpn_tunnel_launch *launch) {"))
        let end = try #require(text.range(of: "\n}\n", range: start.upperBound..<text.endIndex))
        #expect(start.upperBound <= loads[0].lowerBound && loads[0].upperBound <= end.lowerBound)
    }

    /// As the desktop user `setgroups` fails, so the child ends with that
    /// fixed status and `/usr/bin/true` (exit 0) never runs.
    @Test
    func anUnprivilegedLaunchEndsWithTheGroupsStatusBeforeLoading() throws {
        try #require(geteuid() != 0, "tests run as the desktop user")
        let socket = try pipeDescriptors()
        let tunnel = try pipeDescriptors()
        defer { [socket.read, socket.write, tunnel.read, tunnel.write].forEach { close($0) } }
        let child = "/usr/bin/true".withCString { path in
            "true".withCString { name in
                "tunnel".withCString { mode in
                    var launch = zeovpn_tunnel_launch(
                        executable_path: path,
                        argument_zero: name,
                        mode_argument: mode,
                        uid: uid_t(ZEOVPN_ENGINE_ID_FIRST),
                        gid: gid_t(ZEOVPN_ENGINE_ID_FIRST),
                        socket_descriptor: socket.read,
                        tunnel_descriptor: tunnel.read,
                        identity_descriptor: -1, channel_descriptor: -1
                    )
                    return zeovpn_launch_tunnel(&launch)
                }
            }
        }
        try #require(child > 0)
        #expect(exitStatus(child) == Int32(ZEOVPN_CHILD_STATUS_GROUPS))
    }

    @Test
    func aLaunchOutsideTheReservedRangeIsRefusedWithoutAChild() {
        for (uid, gid) in [
            (getuid(), getgid()), (uid_t(33_999), gid_t(34_000)), (uid_t(34_000), gid_t(33_999)),
            (uid_t(34_128), gid_t(34_000)), (uid_t(34_000), gid_t(34_128)), (0, 0),
        ] {
            errno = 0
            let child = "/usr/bin/true".withCString { path in
                var launch = zeovpn_tunnel_launch(
                    executable_path: path, argument_zero: path, mode_argument: path,
                    uid: uid, gid: gid, socket_descriptor: 0, tunnel_descriptor: 1, identity_descriptor: -1, channel_descriptor: -1
                )
                return zeovpn_launch_tunnel(&launch)
            }
            #expect(child == -1)
            #expect(errno == EINVAL)
        }
    }

    @Test
    func anUnprivilegedSweeperEndsWithTheGroupsStatus() throws {
        try #require(geteuid() != 0, "tests run as the desktop user")
        let child = zeovpn_launch_sweeper(uid_t(ZEOVPN_ENGINE_ID_LAST), gid_t(ZEOVPN_ENGINE_ID_LAST))
        try #require(child > 0)
        #expect(exitStatus(child) == Int32(ZEOVPN_CHILD_STATUS_GROUPS))
    }

    @Test
    func aSweeperOutsideTheReservedRangeIsRefusedWithoutAChild() {
        for (uid, gid) in [
            (getuid(), getgid()), (uid_t(33_999), gid_t(34_000)), (uid_t(34_000), gid_t(33_999)),
            (uid_t(34_128), gid_t(34_000)), (uid_t(34_000), gid_t(34_128)), (0, 0),
        ] {
            errno = 0
            #expect(zeovpn_launch_sweeper(uid, gid) == -1)
            #expect(errno == EINVAL)
        }
    }
}
