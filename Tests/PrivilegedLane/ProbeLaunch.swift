#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import ZeoVPNHelperLaunch
@testable import ZeoVPNHelperCore

/// The production C drop/limits with a test executable, not a signed runner
/// verification case. Arguments and fd layout are fixed by this test wrapper.
func launchReservedProbe(
    files: RootLaneFiles, source: String, invokingUID: UInt32, uid: UInt32,
    channel: Int32, survivor: Bool
) throws -> LaneChild {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    guard EngineIdentityRange.all.contains(Int(uid)), POSIXEngineIdentityDirectory().lookup(uid) == .noRecord else {
        throw GuardFailure.invokingIdentity
    }
    try files.verifyProbe(source: source, invokingUID: invokingUID)
    let placeholder = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
    guard placeholder >= 0 else { throw LaneFileFailure.open }
    defer { Darwin.close(placeholder) }
    let role = survivor ? "--survivor" : "--isolation-probe"
    let pid = files.probePath.withCString { path in
        "ZeoVPNPrivilegedLane".withCString { name in
            role.withCString { mode in
                var request = zeovpn_tunnel_launch(executable_path: path, argument_zero: name, mode_argument: mode,
                    uid: uid, gid: uid, socket_descriptor: channel, tunnel_descriptor: placeholder, identity_descriptor: -1,
                    channel_descriptor: -1)
                return zeovpn_launch_tunnel(&request)
            }
        }
    }
    guard pid > 0 else { throw LaneChildError.waitFailed }
    return LaneChild(pid: pid)
}

/// Alive until its parent closes fd3, sends a framed terminal stop, or the
/// bounded deadline expires. No persistent file or process is created here.
func runSurvivor() throws {
    guard CommandLine.arguments.count == 2, EngineIdentityRange.all.contains(Int(getuid())),
          getuid() == geteuid(), getgid() == getuid(), getegid() == getgid() else { throw GuardFailure.invokingIdentity }
    try LaneMessage.configureSocket(3, timeoutSeconds: 1)
    try LaneMessage(kind: .progress, body: Data("survivor-ready".utf8)).write(to: 3)
    try waitForSurvivorControl(descriptor: 3, lifetime: .seconds(120))
}

func waitForSurvivorControl(descriptor fd: Int32, lifetime: Duration) throws {
    var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    let deadline = ContinuousClock.now.advanced(by: lifetime)
    var header = Data()
    while ContinuousClock.now < deadline {
        let remaining = ContinuousClock.now.duration(to: deadline).components
        let milliseconds = min(1_000, max(1, Int(remaining.seconds) * 1_000 + Int(remaining.attoseconds / 1_000_000_000_000_000)))
        let ready = Darwin.poll(&descriptor, 1, Int32(milliseconds))
        if ready < 0 && errno == EINTR { continue }
        guard ready >= 0 else { throw LaneMessageError.ioFailure }
        if ready == 0 { continue }
        var byte: UInt8 = 0
        var count: Int
        repeat { count = recv(fd, &byte, 1, MSG_DONTWAIT) } while count < 0 && errno == EINTR
        if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { continue }
        if count == 0 {
            guard header.isEmpty || header.count == LaneMessage.headerBytes else { throw LaneMessageError.truncated }
            return
        }
        guard count == 1 else { throw LaneMessageError.ioFailure }
        guard header.count < LaneMessage.headerBytes else { throw LaneMessageError.trailingBytes }
        header.append(byte)
        if header.count == LaneMessage.headerBytes {
            let message = try LaneMessage.decode(header)
            guard message.kind == .stop else { throw LaneMessageError.unknownKind }
        }
    }
    guard header.isEmpty else { throw LaneMessageError.ioFailure }
}
#endif
