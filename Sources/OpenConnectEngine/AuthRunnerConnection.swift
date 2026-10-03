import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

/// Owns one verified child and its socket. Reads have a dedicated thread and
/// one lifetime budget; writes run serially off the cooperative executor.
final class AuthRunnerConnection: @unchecked Sendable {
    static let cancellationGrace: Duration = .seconds(2)
    let processID: pid_t
    private let descriptor: Int32
    private let streamClock: @Sendable () -> ContinuousClock.Instant
    private let afterInitialWrite: (@Sendable () async -> Void)?
    private let lock = NSLock()
    private let requests = DispatchSemaphore(value: 0)
    private let writer = DispatchQueue(label: "OpenConnect.auth.write")
    private var receiver: CheckedContinuation<Void, any Error>?
    private var receivedFrame: AuthFrameHandoff?
    private var readerEnded = true
    private var shuttingDown = false
    private var reaped = false
    private var exitStatus: Int32?
    private var graceBegan: ContinuousClock.Instant?
    private var killIssued: ContinuousClock.Instant?
    private var closed = false
    private var cleanup: Task<Void, Never>?
    private var initialWriteClaimed = false

    var terminationStatus: Int32? { lock.withLock { exitStatus } }
    var killDelay: Duration? {
        lock.withLock {
            guard let graceBegan, let killIssued else { return nil }
            return graceBegan.duration(to: killIssued)
        }
    }

    init(processID: pid_t, descriptor: Int32, streamClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
         afterInitialWrite: (@Sendable () async -> Void)? = nil) {
        self.processID = processID
        self.descriptor = descriptor
        self.streamClock = streamClock
        self.afterInitialWrite = afterInitialWrite
    }

    func beginReading() {
        lock.withLock { readerEnded = false }
        Thread { self.readLoop() }.start()
    }

    func receive() async throws -> AuthFrameHandoff {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let accepted = lock.withLock {
                guard !shuttingDown, !readerEnded, receiver == nil else { return false }
                receiver = continuation
                return true
            }
            if accepted { requests.signal() }
            else { continuation.resume(throwing: RunnerProtocolError.endOfStream) }
        }
        // Continuation resumption only wakes the consumer. Publication of the
        // handoff, its lock, and the buffer's initialized contents all uses this
        // shared mutex, establishing an explicit cross-thread happens-before.
        return try lock.withLock {
            guard let frame = receivedFrame else { throw RunnerProtocolError.endOfStream }
            receivedFrame = nil
            return frame
        }
    }

    func send(_ bytes: consuming SecretBytes) async throws {
        let initial = lock.withLock {
            let initial = !initialWriteClaimed
            initialWriteClaimed = true
            return initial
        }
        let handoff = AuthFrameHandoff(bytes)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            writer.async {
                do {
                    guard !self.lock.withLock({ self.shuttingDown }), let frame = handoff.take() else {
                        throw RunnerProtocolError.endOfStream
                    }
                    try RunnerFrameIO.writeFrame(frame, to: self.descriptor, stream: .appToAuth)
                    continuation.resume()
                } catch { continuation.resume(throwing: error) }
            }
        }
        if initial, let afterInitialWrite { await afterInitialWrite() }
    }

    private func readLoop() {
        var budget = RunnerStreamBudget(now: streamClock)
        defer {
            let pending = lock.withLock {
                readerEnded = true
                let pending = receiver
                receiver = nil
                return pending
            }
            pending?.resume(throwing: RunnerProtocolError.endOfStream)
        }
        while true {
            requests.wait()
            guard !lock.withLock({ shuttingDown }) else { return }
            do {
                let frame = try RunnerFrameIO.readFrame(from: descriptor, stream: .authToApp, budget: &budget)
                let handoff = AuthFrameHandoff(frame)
                let pending = lock.withLock {
                    let p = receiver
                    if p != nil { receivedFrame = handoff }
                    receiver = nil
                    return p
                }
                pending?.resume()
            } catch {
                let pending = lock.withLock { let p = receiver; receiver = nil; return p }
                pending?.resume(throwing: error)
                return
            }
        }
    }

    /// Reaping and signalling share a lock: a reaped PID is never signalled.
    private func reapOrKill(killNow: Bool) -> Bool {
        lock.withLock {
            if reaped { return true }
            var status: Int32 = 0
            let result = waitpid(processID, &status, WNOHANG)
            if result == processID || (result < 0 && errno == ECHILD) {
                if result == processID { exitStatus = status }
                reaped = true
                return true
            }
            if killNow {
                if killIssued == nil { killIssued = .now }
                _ = Darwin.kill(processID, SIGKILL)
            }
            return false
        }
    }

    func finish(killImmediately: Bool = false) async {
        // A cancelled runtime consumer must not abandon its child's cleanup.
        let task = lock.withLock {
            if killImmediately, !reaped {
                if killIssued == nil { killIssued = .now }
                _ = Darwin.kill(processID, SIGKILL)
            }
            if let cleanup { return cleanup }
            let task = Task.detached { await self.finishUncancelled(killImmediately: killImmediately) }
            cleanup = task
            return task
        }
        await task.value
    }

    private func finishUncancelled(killImmediately: Bool) async {
        let began = ContinuousClock.now
        lock.withLock { graceBegan = began }
        let deadline = began.advanced(by: Self.cancellationGrace)
        while !reapOrKill(killNow: killImmediately || ContinuousClock.now >= deadline) {
            try? await Task.sleep(for: .milliseconds(10))
        }
        lock.withLock { shuttingDown = true; receivedFrame = nil }
        _ = shutdown(descriptor, SHUT_RDWR)
        requests.signal()
        while !lock.withLock({ readerEnded }) { try? await Task.sleep(for: .milliseconds(1)) }
        // Close after pending writes and only once. No I/O owner can use this
        // descriptor after it becomes available for reuse.
        await withCheckedContinuation { continuation in
            writer.async {
                self.lock.withLock {
                    if !self.closed { close(self.descriptor); self.closed = true }
                }
                continuation.resume()
            }
        }
    }
}
