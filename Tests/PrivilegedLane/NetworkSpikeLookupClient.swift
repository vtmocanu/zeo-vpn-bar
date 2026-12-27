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

/// The client replies and exits between the session's empty poll and its exit
/// check: the next poll reads the buffered reply, or classifies an exit that
/// sent none. The child waits on its socket, so the order is fixed.
func networkSpikeLookupSessionExitControls() throws {
    let frame = try LaneMessage(kind: .progress, body: JSONEncoder().encode(
        NetworkSpikeLookupReply(.firstAnswer, startMicroseconds: 10, endMicroseconds: 20))).encoded()
    let octal = frame.map { byte in
        let digits = String(byte, radix: 8)
        return "\\" + String(repeating: "0", count: 3 - digits.count) + digits
    }.joined()
    for (command, expected) in [("read x <&1; printf '\(octal)'", RootNetworkSpikeFailure?.none),
                                ("read x <&1; exit 77", .lookupClientRefused), ("read x <&1; exit 0", .lookupClientFailed)] {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
        try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 1) }
        let child = try networkSpikeControlShellChild(command, stdout: pair[1])
        Darwin.close(pair[1]); pair[1] = -1
        // The session owns the descriptor and the child from here.
        let descriptor = pair[0]; pair[0] = -1
        let session = RootNetworkSpikeLookupSession(descriptor: descriptor, child: child, method: .getaddrinfo)
        defer { session.abandon() }
        var exited = false
        let first = try session.poll(milliseconds: 0, beforeExitCheck: {
            var newline: UInt8 = 10
            guard Darwin.write(descriptor, &newline, 1) == 1 else { return }
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while !exited && ContinuousClock.now < deadline {
                exited = try child.poll() != nil
                if !exited { Thread.sleep(forTimeInterval: 0.005) }
            }
        })
        guard first == nil, exited else { throw RootNetworkSpikeFailure.protocolViolation }
        do {
            guard try session.poll(milliseconds: 0) == .firstAnswer, expected == nil,
                  session.childInterval?.start == 10, session.childInterval?.end == 20
            else { throw RootNetworkSpikeFailure.protocolViolation }
        } catch let failure as RootNetworkSpikeFailure where expected != nil && failure == expected { /* Classified. */ }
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
    let name = request.queryName
    let outcome: NetworkSpikeLookupOutcome
    var started: Int64?, ended: Int64?
    guard request.method != .dscacheutil else { throw RootNetworkSpikeFailure.protocolViolation }
    guard networkSpikeClientAccepts(request, routeSliceBuild: laneRouteSliceBuild) else { throw RootNetworkSpikeFailure.protocolViolation }
    do {
        let mode: Int32 = request.method == .getaddrinfo ? 0 : request.method == .multiResolver ? 1 : 2
        let expect: Int32 = request.expectsFixtureAnswer ? 1 : 0
        started = Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000)
        let code = name.withCString { zeovpn_lane_network_lookup_expecting($0, mode, expect) }
        ended = Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000)
        let outcomes: [NetworkSpikeLookupOutcome] = [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost,
            .temporaryFailure, .serverFailure, .negativeAnswer, .noAnswer, .otherFailure]
        outcome = (0..<outcomes.count).contains(Int(code)) ? outcomes[Int(code)] : .otherFailure
    }
    try LaneMessage(kind: .progress, body: JSONEncoder().encode(NetworkSpikeLookupReply(outcome, startMicroseconds: started,
                                                                                         endMicroseconds: ended))).write(to: 3)
    _ = shutdown(3, SHUT_WR)
}

/// A route-slice build's client asks only measurement 18's fixture request
/// and its unmatched control; a normal build's never asks the fixture one.
/// dscacheutil is never this role's.
func networkSpikeClientAccepts(_ request: NetworkSpikeLookupRequest, routeSliceBuild: Bool) -> Bool {
    guard request.method != .dscacheutil else { return false }
    // Measurement 18's unmatched control: a name outside every match domain,
    // which no fixture answers, is the route-slice build's one other request.
    if routeSliceBuild, request.name == .unmatched { return [.getaddrinfo, .multiResolver].contains(request.method) }
    return request.expectsFixtureAnswer == routeSliceBuild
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

/// A lookup client whose setup failed and whose reaping could not be confirmed.
struct LookupChildUnreaped: Error {}

/// One spawned lookup client, polled without blocking so a caller can keep
/// sampling the capture while it runs. `stop` confirms termination and
/// reaping or throws; `abandon` is best-effort cleanup for failure paths.
/// Both are bounded and become no-ops once either has finished.
final class RootNetworkSpikeLookupSession {
    private var descriptor: Int32
    private let child: LaneChild
    private let method: NetworkSpikeMethod
    /// The fixture request's name, when it is one.
    private var fixture: String?
    private var output = Data()
    private var reply = NetworkSpikeLookupReplyBuffer()
    private var endOfOutput = false
    private var stopped = false
    /// The child's own lookup boundaries from its reply, when it sent them.
    private(set) var childInterval: (start: Int64, end: Int64)?

    init(request: NetworkSpikeLookupRequest, identity: InvokingIdentity) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw RootNetworkSpikeFailure.worker }
        let source = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw RootNetworkSpikeFailure.worker }
        var keep = false
        defer { if !keep { pair.forEach { if $0 >= 0 { Darwin.close($0) } } } }
        try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 15) }
        let name = request.queryName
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
        Darwin.close(pair[1])
        do {
            if request.method != .dscacheutil {
                try networkSpikeLookupClientSetup(LaneMessage(kind: .setup, body: JSONEncoder().encode(request)), to: pair[0], child: child)
            }
        } catch {
            Darwin.close(pair[0]); keep = true
            // A child that cannot be confirmed reaped is reported as such, not as the setup failure.
            do { _ = try child.stop(grace: .seconds(1)) } catch { throw LookupChildUnreaped() }
            throw error
        }
        keep = true
        descriptor = pair[0]; self.child = child; method = request.method; fixture = request.expectsFixtureAnswer ? request.hostname : nil
    }

    /// A session over an already running child, for the native controls.
    init(descriptor: Int32, child: LaneChild, method: NetworkSpikeMethod) {
        self.descriptor = descriptor; self.child = child; self.method = method
    }
    deinit { abandon() }

    /// Waits at most `milliseconds` for input; the outcome once the client has finished.
    func poll(milliseconds: Int32) throws -> NetworkSpikeLookupOutcome? {
        try poll(milliseconds: milliseconds, beforeExitCheck: {})
    }

    /// `beforeExitCheck` runs between an empty poll and the exit check, for the native controls.
    func poll(milliseconds: Int32, beforeExitCheck: () throws -> Void) throws -> NetworkSpikeLookupOutcome? {
        guard !stopped else { throw RootNetworkSpikeFailure.worker }
        if endOfOutput {
            guard let status = try child.poll() else { Thread.sleep(forTimeInterval: Double(milliseconds) / 1_000); return nil }
            return NetworkSpikeInterpretation.dscacheutil(output: output, success: status.exitStatus == 0, fixture: fixture)
        }
        var input = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        let ready = Darwin.poll(&input, 1, milliseconds)
        if ready < 0 && errno == EINTR { return nil }
        guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
        if ready > 0 && method == .dscacheutil {
            var buffer = [UInt8](repeating: 0, count: 1024)
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            guard count >= 0 else { if errno == EINTR { return nil }; throw RootNetworkSpikeFailure.worker }
            if count > 0 {
                guard output.count + count <= 8192 else { throw RootNetworkSpikeFailure.worker }
                output.append(contentsOf: buffer.prefix(count)); return nil
            }
            endOfOutput = true
            return nil
        }
        if ready > 0 {
            // Only the bytes already available: a partial frame waits for a later poll.
            var buffer = [UInt8](repeating: 0, count: 512)
            let count = recv(descriptor, &buffer, buffer.count, MSG_DONTWAIT)
            if count < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { return nil }
                throw RootNetworkSpikeFailure.worker
            }
            if count == 0 { throw networkSpikeLookupClientDeparture(child) }
            let frame: LaneMessage
            do {
                guard let complete = try reply.append(Data(buffer.prefix(count))) else { return nil }
                frame = complete
            } catch is LaneMessageError { throw RootNetworkSpikeFailure.protocolViolation }
            guard frame.kind == .progress else { throw RootNetworkSpikeFailure.protocolViolation }
            let reply = try JSONDecoder().decode(NetworkSpikeLookupReply.self, from: frame.body)
            guard method.lookupOutcomes.contains(reply.outcome) else { throw RootNetworkSpikeFailure.protocolViolation }
            if let start = reply.startMicroseconds, let end = reply.endMicroseconds, end >= start { childInterval = (start, end) }
            return reply.outcome
        }
        try beforeExitCheck()
        // The client replies and then exits: an exit seen here may follow a
        // reply that arrived after the poll above. An exited client's channel
        // is always readable (its reply, or its end), so the next poll reads
        // it; an end without a reply is classified there.
        if method != .dscacheutil, try child.poll() != nil {
            var after = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let readable = Darwin.poll(&after, 1, 0)
            if readable < 0 && errno == EINTR { return nil }
            guard readable > 0 else { throw RootNetworkSpikeFailure.worker }
        }
        return nil
    }

    func stop() throws {
        guard !stopped else { return }
        _ = try child.stop(grace: .seconds(1))
        stopped = true
        Darwin.close(descriptor)
    }

    func abandon() {
        guard !stopped else { return }
        stopped = true
        _ = try? child.stop(grace: .seconds(1))
        Darwin.close(descriptor)
    }
}

func rootNetworkSpikeLookup(request: NetworkSpikeLookupRequest, identity: InvokingIdentity,
                            capture: RootNetworkSpikeCapture?,
                            seconds: Int = 60, monitor: () throws -> Void = {}) throws -> (NetworkSpikeLookupOutcome, UInt32) {
    let session = try RootNetworkSpikeLookupSession(request: request, identity: identity)
    // Best effort, as before this session type existed.
    defer { session.abandon() }
    let start = ContinuousClock.now, deadline = start.advanced(by: .seconds(seconds))
    func elapsed() -> UInt32 {
        let e = start.duration(to: .now).components
        return UInt32(max(0, min(600_000, e.seconds * 1000 + e.attoseconds / 1_000_000_000_000_000)))
    }
    var nextMonitor = start
    while ContinuousClock.now < deadline {
        try capture?.sample()
        if ContinuousClock.now >= nextMonitor {
            try monitor(); nextMonitor = ContinuousClock.now.advanced(by: .milliseconds(250))
        }
        if let outcome = try session.poll(milliseconds: 50) {
            try monitor()
            return (outcome, elapsed())
        }
    }
    return (.deadline, elapsed())
}
#endif
