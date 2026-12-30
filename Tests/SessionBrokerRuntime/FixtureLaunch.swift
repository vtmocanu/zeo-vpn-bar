import Darwin
import Foundation
import SessionBrokerCore
import SessionBrokerSupport

/// The gateway fixture the scoped-DNS case starts (PRD #4 M3 D2c-3), as the
/// desktop user, with the broker holding both ends of its standard streams.
public struct FixtureChild: Sendable {
    public let pid: pid_t
    /// The write end of the child's standard input: closing it stops the
    /// fixture (`--stop-on-eof`).
    public let input: Int32
    /// The read end of the child's standard output.
    public let output: Int32
}

public enum FixtureLaunchFailure: Error, Equatable, Sendable {
    case pipe(Int32)
    case closeOnExec(Int32)
    case spawn(Int32)
    case read(Int32)
    case endOfOutput
    case deadline
    case readiness(FixtureReadiness.Failure)
}

public enum FixtureLaunch {
    /// Starts `executable` with the fixed scoped-DNS arguments; its standard
    /// error goes to `errorLog`, which the caller keeps owning. Every pipe
    /// end is close-on-exec before the fork (the launcher hands the child
    /// its own copies); if any cannot be marked, nothing is started.
    public static func start(executable: String, stateDirectory: String, user: InvokingUser, errorLog: Int32,
                             markCloseOnExec: (Int32) -> Int32 = { fcntl($0, F_SETFD, FD_CLOEXEC) }) throws -> FixtureChild {
        var input: [Int32] = [-1, -1], output: [Int32] = [-1, -1]
        guard pipe(&input) == 0 else { throw FixtureLaunchFailure.pipe(errno) }
        guard pipe(&output) == 0 else {
            let saved = errno
            close(input[0]); close(input[1])
            throw FixtureLaunchFailure.pipe(saved)
        }
        let ends = input + output
        for descriptor in ends where markCloseOnExec(descriptor) != 0 {
            let saved = errno
            ends.forEach { close($0) }
            throw FixtureLaunchFailure.closeOnExec(saved)
        }
        let pid = zeovpn_broker_spawn_fixture(executable, stateDirectory, user.uid, user.gid, input[0], output[1], errorLog)
        let saved = errno
        close(input[0]); close(output[1])
        guard pid > 0 else {
            close(input[1]); close(output[0])
            throw FixtureLaunchFailure.spawn(saved)
        }
        return FixtureChild(pid: pid, input: input[1], output: output[0])
    }

    /// Reads `output` until both slots are ready, within `limit`. Returns the
    /// readiness and any bytes already read past the second readiness line.
    public static func readReadiness(from output: Int32, within limit: Duration,
                                     now: () -> ContinuousClock.Instant = { .now })
        throws -> (ready: [String: FixtureSlotReady], rest: [UInt8]) {
        let deadline = now().advanced(by: limit)
        var readiness = FixtureReadiness()
        var pending: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while true {
            while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
                // A read that returned late never counts: the deadline is
                // checked again before each line is taken.
                guard now() < deadline else { throw FixtureLaunchFailure.deadline }
                let line = Array(pending[..<newline])
                pending.removeSubrange(...newline)
                do { try readiness.accept(line) } catch let failure as FixtureReadiness.Failure {
                    throw FixtureLaunchFailure.readiness(failure)
                }
                if readiness.isComplete { return (readiness.ready, pending) }
            }
            guard pending.count <= FixtureReadiness.maximumLineBytes else {
                throw FixtureLaunchFailure.readiness(.oversizeLine)
            }
            let left = now().duration(to: deadline)
            guard left > .zero else { throw FixtureLaunchFailure.deadline }
            let (seconds, attoseconds) = left.components
            let milliseconds = Int32(clamping: seconds * 1_000 + attoseconds / 1_000_000_000_000_000 + 1)
            var descriptor = pollfd(fd: output, events: Int16(POLLIN), revents: 0)
            let polled = poll(&descriptor, 1, min(milliseconds, 1_000))
            if polled < 0 {
                if errno == EINTR { continue }
                throw FixtureLaunchFailure.read(errno)
            }
            guard polled > 0 else { continue }
            let count = buffer.withUnsafeMutableBytes { read(output, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                throw FixtureLaunchFailure.read(errno)
            }
            guard count > 0 else { throw FixtureLaunchFailure.endOfOutput }
            pending += buffer[..<count]
        }
    }
}
