#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol

enum LaneChildError: String, Error { case waitFailed, signalFailed, reapTimedOut }
struct LaneChildOutcome: Equatable {
    let forced: Bool
    let exitStatus: Int32?
    let signal: Int32?
}

/// Owns an unreaped native-launcher child. All waitpid and signal operations
/// run under the same lock, so another thread cannot reap between the ownership
/// check and kill. No signal is sent after this instance reaps the child.
final class LaneChild: @unchecked Sendable {
    let pid: pid_t
    private let lock = NSLock()
    private var outcome: LaneChildOutcome?
    private var forced = false
    init(pid: pid_t) { precondition(pid > 0); self.pid = pid }

    func poll() throws -> LaneChildOutcome? {
        try lock.withLock { try pollLocked() }
    }

    private func pollLocked() throws -> LaneChildOutcome? {
        if let outcome { return outcome }
        var status: Int32 = 0
        var result: pid_t
        repeat { result = waitpid(pid, &status, WNOHANG) } while result < 0 && errno == EINTR
        if result == 0 { return nil }
        // ECHILD is an ownership failure, never invented clean completion.
        guard result == pid else { throw LaneChildError.waitFailed }
        let number = status & 0x7F
        let value = LaneChildOutcome(forced: forced, exitStatus: number == 0 ? (status >> 8) & 0xFF : nil,
            signal: number == 0 ? nil : number)
        outcome = value
        return value
    }

    func sendTermination() throws {
        try lock.withLock {
            if try pollLocked() != nil { return }
            guard Darwin.kill(pid, SIGTERM) == 0 else { throw LaneChildError.signalFailed }
        }
    }

    /// Only for an agent that was told to listen for it: asks for one new
    /// connection, as the app does when a VPN passes nothing any more.
    func requestReconnect() throws { try ask() }

    /// Only for an agent that was told to listen for it: gives the user's yes
    /// to the names that its VPN waits with, as the app does.
    func requestApproval() throws { try ask() }

    /// Only for an agent that was told to listen for it: takes back what was
    /// approved for its VPN, as the app does.
    func requestTakeBack() throws { try ask() }

    /// An agent listens for one of the three, never for more.
    private func ask() throws {
        try lock.withLock {
            guard try pollLocked() == nil, Darwin.kill(pid, SIGUSR1) == 0 else { throw LaneChildError.signalFailed }
        }
    }

    /// The caller must continue serving helper RPCs during this grace period,
    /// allowing the agent's real disconnect to finish before a forced kill.
    func stop(grace: Duration = .seconds(20)) throws -> LaneChildOutcome {
        try sendTermination()
        let deadline = ContinuousClock.now.advanced(by: grace)
        while ContinuousClock.now < deadline {
            if let value = try poll() { return value }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return try killAndReap()
    }

    /// Startup refusal: no cooperative signal is safe to assume before the
    /// auth agent proves that its cancellation handler is installed.
    func killAndReap() throws -> LaneChildOutcome {
        try killAndReap(markForced: true)
    }

    /// Deliberate crash injection, distinct from a cleanup grace timeout.
    func killForCrashCase() throws -> LaneChildOutcome {
        try killAndReap(markForced: false)
    }

    private func killAndReap(markForced: Bool) throws -> LaneChildOutcome {
        try lock.withLock {
            if try pollLocked() != nil { return }
            guard Darwin.kill(pid, SIGKILL) == 0 else { throw LaneChildError.signalFailed }
            forced = forced || markForced
        }
        let reapDeadline = ContinuousClock.now.advanced(by: .seconds(5))
        while ContinuousClock.now < reapDeadline {
            if let value = try poll() { return value }
            Thread.sleep(forTimeInterval: 0.01)
        }
        throw LaneChildError.reapTimedOut
    }
}
#endif
