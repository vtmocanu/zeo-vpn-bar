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
@Suite("Helper launch shim, unprivileged")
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

    @Test
    func invalidMovesAreRefused() {
        let cases: [[zeovpn_descriptor_move]] = [
            [zeovpn_descriptor_move(source: 0, target: 2)],
            [zeovpn_descriptor_move(source: -1, target: 3)],
            [zeovpn_descriptor_move(source: 0, target: 3), zeovpn_descriptor_move(source: 1, target: 3)],
            Array(repeating: zeovpn_descriptor_move(source: 0, target: 3), count: 4),
        ]
        for moves in cases {
            errno = 0
            let result = moves.withUnsafeBufferPointer { zeovpn_move_descriptors($0.baseAddress, Int32($0.count)) }
            #expect(result == -1)
            #expect(errno == EINVAL)
        }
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
                        identity_descriptor: -1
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
        for (uid, gid) in [(getuid(), getgid()), (uid_t(33_999), gid_t(34_000)), (uid_t(34_000), gid_t(34_128)), (0, 0)] {
            errno = 0
            let child = "/usr/bin/true".withCString { path in
                var launch = zeovpn_tunnel_launch(
                    executable_path: path, argument_zero: path, mode_argument: path,
                    uid: uid, gid: gid, socket_descriptor: 0, tunnel_descriptor: 1, identity_descriptor: -1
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
        for (uid, gid) in [(getuid(), getgid()), (uid_t(34_128), gid_t(34_000)), (0, 0)] {
            errno = 0
            #expect(zeovpn_launch_sweeper(uid, gid) == -1)
            #expect(errno == EINVAL)
        }
    }
}
