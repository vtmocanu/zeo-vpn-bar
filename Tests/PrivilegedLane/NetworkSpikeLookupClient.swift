#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

struct NetworkSpikeDesktopParent: Equatable {
    let realUID: uid_t
    let effectiveUID: uid_t
    let executablePath: String
}

/// The desktop lookup client's view of its root parent. A desktop UID cannot
/// read another user's libproc BSD info (`proc_pidinfo` returns EPERM on macOS
/// build 26B131), so credentials come from the kernel process table and only
/// the path from `proc_pidpath`. nil when either read fails.
func networkSpikeDesktopParent(_ pid: pid_t) -> NetworkSpikeDesktopParent? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard pid > 0, sysctl(&name, 4, &info, &size, nil, 0) == 0,
          size == MemoryLayout<kinfo_proc>.stride, info.kp_proc.p_pid == pid else { return nil }
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let length = proc_pidpath(pid, &path, UInt32(path.count))
    guard length > 0 else { return nil }
    return NetworkSpikeDesktopParent(
        realUID: info.kp_eproc.e_pcred.p_ruid,
        effectiveUID: info.kp_eproc.e_ucred.cr_uid,
        executablePath: String(decoding: path.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self))
}

/// Run without root: a root process (launchd) and this process must both be
/// readable with their real credentials, and a missing process must not be.
func networkSpikeDesktopParentControls() throws {
    guard getuid() != 0 else { return }
    guard let launchd = networkSpikeDesktopParent(1), launchd.realUID == 0, launchd.effectiveUID == 0,
          launchd.executablePath == "/sbin/launchd",
          let own = networkSpikeDesktopParent(getpid()), own.realUID == getuid(), own.effectiveUID == geteuid(),
          networkSpikeDesktopParent(0) == nil, networkSpikeDesktopParent(Int32.max) == nil
    else { throw GuardFailure.invokingIdentity }
}

/// A client that closes without replying is reported by its exit status, not
/// as an anonymous truncated channel.
func networkSpikeLookupClientDepartureControls() throws {
    func departure(_ status: Int32?, signal: Int32? = nil, forced: Bool = false) -> RootNetworkSpikeFailure {
        networkSpikeLookupClientDeparture(LaneChildOutcome(forced: forced, exitStatus: status, signal: signal))
    }
    guard departure(77) == .lookupClientRefused, departure(70) == .lookupClientFailed,
          departure(0) == .lookupClientFailed, departure(77, forced: true) == .lookupClientFailed,
          departure(nil, signal: SIGKILL) == .lookupClientFailed,
          networkSpikeWorkerFailure(RootNetworkSpikeFailure.lookupClientRefused, stage: .caseOperation)
              == .init(stage: .caseOperation, errorID: .lookupClientRefused),
          networkSpikeWorkerFailure(RootNetworkSpikeFailure.lookupClientFailed, stage: .caseOperation)
              == .init(stage: .caseOperation, errorID: .lookupClientFailed)
    else { throw RootNetworkSpikeFailure.protocolViolation }

    // Real native exits through the same reply and setup paths the worker uses.
    for (command, expected) in [("exit 77", RootNetworkSpikeFailure.lookupClientRefused),
                                ("exit 70", .lookupClientFailed), ("kill -TERM $$", .lookupClientFailed)] {
        for path in ["reply", "setup"] {
            var pair: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
            defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
            try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 1) }
            let child = try networkSpikeControlShellChild(command, stdout: pair[1])
            defer { _ = try? child.stop(grace: .milliseconds(100)) }
            Darwin.close(pair[1]); pair[1] = -1
            do {
                if path == "reply" {
                    _ = try networkSpikeLookupClientReply(from: pair[0], child: child)
                } else {
                    // Let the child exit first so the write meets a closed peer.
                    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
                    while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
                    try networkSpikeLookupClientSetup(LaneMessage(kind: .setup, body: Data("{}".utf8)), to: pair[0], child: child)
                }
                throw RootNetworkSpikeFailure.protocolViolation
            } catch let failure as RootNetworkSpikeFailure where failure == expected { /* Classified. */ }
        }
    }
}

func runNetworkSpikeLookupClient() throws {
    guard getuid() >= 500, geteuid() == getuid(), CommandLine.arguments.count == 2 else { throw GuardFailure.desktopRequired }
    var uid: uid_t = 1, gid: gid_t = 1
    var parentPID: pid_t = 0
    var parentSize = socklen_t(MemoryLayout<pid_t>.size)
    guard getpeereid(3, &uid, &gid) == 0, uid == 0, gid == 0,
          getsockopt(3, SOL_LOCAL, LOCAL_PEERPID, &parentPID, &parentSize) == 0, parentPID == getppid(),
          let parent = networkSpikeDesktopParent(getppid()), parent.realUID == 0, parent.effectiveUID == 0,
          URL(fileURLWithPath: parent.executablePath).lastPathComponent == "ZeoVPNPrivilegedLane" else { throw GuardFailure.invokingIdentity }
    try RootInstalledProducts.validatePath(URL(fileURLWithPath: parent.executablePath).deletingLastPathComponent().path)
    try LaneMessage.configureSocket(3)
    let setup = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(15)))
    guard setup.kind == .setup else { throw LaneMessageError.unknownKind }
    let request = try JSONDecoder().decode(NetworkSpikeLookupRequest.self, from: setup.body)
    let name = request.hostname + (request.name == .short ? "" : ".")
    let outcome: NetworkSpikeLookupOutcome
    guard request.method != .dscacheutil else { throw RootNetworkSpikeFailure.protocolViolation }
    do {
        let mode: Int32 = request.method == .getaddrinfo ? 0 : request.method == .multiResolver ? 1 : 2
        let code = name.withCString { zeovpn_lane_network_lookup($0, mode) }
        let outcomes: [NetworkSpikeLookupOutcome] = [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost,
            .temporaryFailure, .serverFailure, .negativeAnswer, .noAnswer, .otherFailure]
        outcome = (0..<outcomes.count).contains(Int(code)) ? outcomes[Int(code)] : .otherFailure
    }
    try LaneMessage(kind: .progress, body: JSONEncoder().encode(NetworkSpikeLookupReply(outcome))).write(to: 3)
    _ = shutdown(3, SHUT_WR)
}

/// The client closed its channel without a reply. Its standard descriptors go
/// to /dev/null, so its exit status is the only diagnostic: 77 is a refused
/// role guard (for example parent authentication); anything else, including
/// no exit within a second, is a client failure.
func networkSpikeLookupClientDeparture(_ child: LaneChild) -> RootNetworkSpikeFailure {
    let deadline = ContinuousClock.now.advanced(by: .seconds(1))
    while ContinuousClock.now < deadline {
        guard let outcome = try? child.poll() else { Thread.sleep(forTimeInterval: 0.01); continue }
        return networkSpikeLookupClientDeparture(outcome)
    }
    return .lookupClientFailed
}

func networkSpikeLookupClientDeparture(_ outcome: LaneChildOutcome) -> RootNetworkSpikeFailure {
    outcome.exitStatus == 77 && !outcome.forced ? .lookupClientRefused : .lookupClientFailed
}

/// A client that refuses before reading its setup can close first, so a failed
/// setup write is classified the same way as a missing reply.
func networkSpikeLookupClientSetup(_ message: LaneMessage, to descriptor: Int32, child: LaneChild) throws {
    do { try message.write(to: descriptor) }
    catch is LaneMessageError { throw networkSpikeLookupClientDeparture(child) }
}

func networkSpikeLookupClientReply(from descriptor: Int32, child: LaneChild) throws -> LaneMessage {
    do { return try LaneMessage.read(from: descriptor, deadline: .now.advanced(by: .seconds(2))) }
    catch LaneMessageError.truncated { throw networkSpikeLookupClientDeparture(child) }
}

func rootNetworkSpikeLookup(request: NetworkSpikeLookupRequest, identity: InvokingIdentity,
                            capture: RootNetworkSpikeCapture?,
                            seconds: Int = 60, monitor: () throws -> Void = {}) throws -> (NetworkSpikeLookupOutcome, UInt32) {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw RootNetworkSpikeFailure.worker }
    let source = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw RootNetworkSpikeFailure.worker }
    defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
    try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 15) }
    let name = request.hostname + (request.name == .short ? "" : ".")
    let pid: pid_t
    if request.method == .dscacheutil {
        let executable = try LaneFiles.openExecutable("/usr/bin/dscacheutil", invokingUID: 0)
        Darwin.close(executable)
        pid = name.withCString { zeovpn_lane_spawn_desktop_dscacheutil($0, identity.uid, identity.gid, pair[1]) }
    } else {
        pid = source.withCString { zeovpn_lane_spawn_desktop_network_lookup($0, identity.uid, identity.gid, pair[1]) }
    }
    guard pid > 0 else { throw RootNetworkSpikeFailure.worker }
    let child = LaneChild(pid: pid)
    defer { _ = try? child.stop(grace: .seconds(1)) }
    Darwin.close(pair[1]); pair[1] = -1
    if request.method != .dscacheutil {
        try networkSpikeLookupClientSetup(LaneMessage(kind: .setup, body: JSONEncoder().encode(request)), to: pair[0], child: child)
    }
    var output = Data(), buffer = [UInt8](repeating: 0, count: 1024)
    let start = ContinuousClock.now, deadline = start.advanced(by: .seconds(seconds))
    var nextMonitor = start
    while ContinuousClock.now < deadline {
        try capture?.sample()
        if ContinuousClock.now >= nextMonitor {
            try monitor(); nextMonitor = ContinuousClock.now.advanced(by: .milliseconds(250))
        }
        var input = pollfd(fd: pair[0], events: Int16(POLLIN), revents: 0)
        let ready = poll(&input, 1, 50)
        if ready < 0 && errno == EINTR { continue }
        guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
        if ready > 0 && request.method == .dscacheutil {
            let count = Darwin.read(pair[0], &buffer, buffer.count)
            guard count >= 0 else { if errno == EINTR { continue }; throw RootNetworkSpikeFailure.worker }
            if count > 0 {
                guard output.count + count <= 8192 else { throw RootNetworkSpikeFailure.worker }
                output.append(contentsOf: buffer.prefix(count)); continue
            }
            while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            guard let status = try child.poll() else { break }
            try monitor()
            let elapsed = start.duration(to: .now).components
            return (NetworkSpikeInterpretation.dscacheutil(output: output, success: status.exitStatus == 0),
                UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
        }
        if ready > 0 {
            let frame = try networkSpikeLookupClientReply(from: pair[0], child: child)
            guard frame.kind == .progress else { throw RootNetworkSpikeFailure.protocolViolation }
            let reply = try JSONDecoder().decode(NetworkSpikeLookupReply.self, from: frame.body)
            guard request.method.lookupOutcomes.contains(reply.outcome) else { throw RootNetworkSpikeFailure.protocolViolation }
            try monitor()
            let elapsed = start.duration(to: .now).components
            return (reply.outcome, UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
        }
        if request.method != .dscacheutil, try child.poll() != nil { throw RootNetworkSpikeFailure.worker }
    }
    let elapsed = start.duration(to: .now).components
    return (.deadline, UInt32(max(0, min(600_000, elapsed.seconds * 1000 + elapsed.attoseconds / 1_000_000_000_000_000))))
}
#endif
