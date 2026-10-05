#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

func relayControls() async throws {
    var sockets: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { throw LaneMessageError.ioFailure }
    defer { sockets.forEach { Darwin.close($0) } }
    try sockets.forEach { try LaneMessage.configureSocket($0) }
    let peer = sockets[1]
    let transport = LaneAgentTransport(descriptor: sockets[0])
    let bodies = [Data(), Data((0..<65_536).map { UInt8(truncatingIfNeeded: $0) })]
    async let served: Void = withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        DispatchQueue.global().async {
            do {
                var requests: [Data] = []
                var progressCount = 0
                for _ in 0..<3 {
                    let message = try LaneMessage.read(from: peer)
                    switch message.kind {
                    case .helperRequest:
                        requests.append(message.body)
                        try LaneMessage(kind: .helperReply, body: message.body).write(to: peer)
                    case .progress:
                        guard message.body == Data("connected".utf8) else { throw LaneMessageError.ioFailure }
                        progressCount += 1
                    default: throw LaneMessageError.unknownKind
                    }
                }
                guard requests.count == 2, requests.contains(bodies[0]), requests.contains(bodies[1]),
                      progressCount == 1 else { throw LaneMessageError.ioFailure }
                continuation.resume()
            } catch { continuation.resume(throwing: error) }
        }
    }
    async let empty = transport.send(bodies[0])
    async let full = transport.send(bodies[1])
    try transport.progress(.connected)
    let (emptyReply, fullReply) = try await (empty, full)
    guard emptyReply == bodies[0], fullReply == bodies[1] else { throw LaneMessageError.ioFailure }
    try await served

    // A progress frame in the RPC reply position must fail closed.
    try LaneMessage(kind: .progress, body: Data("connected".utf8)).write(to: peer)
    do { _ = try await transport.send(Data([0])); throw LaneMessageError.ioFailure }
    catch let error as LaneMessageError { guard error == .unknownKind else { throw error } }
    let lastRequest = try LaneMessage.read(from: peer)
    guard lastRequest.kind == .helperRequest, lastRequest.body == Data([0]) else { throw LaneMessageError.ioFailure }
    do { _ = try await transport.send(Data([1])); throw LaneMessageError.unknownKind }
    catch let error as LaneMessageError { guard error == .ioFailure else { throw error } }
    try LaneMessage.requireEnd(from: peer)
}

/// Actual exec of the fixed auth role, malformed input rejection and reaping.
/// A separate stopped child makes the forced-kill branch deterministic.
func authAgentControls() throws {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.buildProductMissing }
    let ownPath = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    for force in [false, true] {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let pid = ownPath.withCString { zeovpn_lane_spawn_desktop_auth_agent($0, getuid(), getgid(), pair[1]) }
        guard pid > 0 else { throw LaneMessageError.ioFailure }
        let child = LaneChild(pid: pid)
        var initialized = false
        defer {
            if initialized { _ = try? child.stop(grace: .zero) }
            else { _ = try? child.killAndReap() }
        }
        try waitForAgentReady(descriptor: pair[0], lifetime: .seconds(15))
        initialized = true
        if force {
            // This is still our unreaped child. Confirm the stopped state;
            // SIGTERM cannot run its handler until resumed, forcing SIGKILL.
            guard Darwin.kill(pid, SIGSTOP) == 0 else { throw LaneMessageError.ioFailure }
            var status: Int32 = 0
            var waited: pid_t
            repeat { waited = waitpid(pid, &status, WUNTRACED) } while waited < 0 && errno == EINTR
            guard waited == pid, status & 0xFF == 0x7F else { throw LaneMessageError.ioFailure }
            let outcome = try child.stop(grace: .zero)
            guard outcome.forced, outcome.signal == SIGKILL, outcome.exitStatus == nil else {
                report("agent-exec-controls", "fail", outcome.signal == SIGTERM ? "terminated-before-force" : "unexpected-forced-outcome")
                throw LaneMessageError.ioFailure
            }
            // Polling/repeating stop preserves the recorded outcome and does
            // not signal a PID whose ownership ended with waitpid.
            guard try child.poll() == outcome, try child.stop(grace: .zero) == outcome else { throw LaneMessageError.ioFailure }
        } else {
            let invalid = Data([1, 255, 0, 0, 0, 0])
            guard invalid.withUnsafeBytes({ Darwin.write(pair[0], $0.baseAddress, $0.count) }) == invalid.count else {
                throw LaneMessageError.ioFailure
            }
            let deadline = ContinuousClock.now.advanced(by: .seconds(15))
            var outcome: LaneChildOutcome?
            while ContinuousClock.now < deadline {
                outcome = try child.poll()
                if outcome != nil { break }
                Thread.sleep(forTimeInterval: 0.01)
            }
            guard outcome == LaneChildOutcome(forced: false, exitStatus: 70, signal: nil) else {
                report("agent-exec-controls", "fail", "unexpected-refusal-outcome")
                throw LaneMessageError.ioFailure
            }
        }
    }
}
#endif
