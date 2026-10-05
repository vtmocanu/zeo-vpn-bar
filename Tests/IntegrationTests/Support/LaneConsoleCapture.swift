import Darwin
import Foundation

/// A bounded capture of the in-process app/helper's stdout and stderr. Runner
/// children still get /dev/null through their production/test launch actions.
/// This is used only by the serialized engine-journey suite.
final class LaneConsoleCapture: @unchecked Sendable {
    private actor Gate {
        private var active = false
        private var waiters: [CheckedContinuation<Void, Never>] = []
        func acquire() async {
            if !active { active = true; return }
            await withCheckedContinuation { waiters.append($0) }
        }
        func release() {
            if waiters.isEmpty { active = false }
            else { waiters.removeFirst().resume() }
        }
    }
    private static let gate = Gate()
    private final class State: @unchecked Sendable {
        let lock = NSLock()
        var bytes = Data()
        var overflow = false
    }
    private let state = State()
    private let done = DispatchSemaphore(value: 0)
    private let savedOutput: Int32
    private let savedError: Int32
    private var writeDescriptor: Int32
    private var finished = false
    private var ownsGate = true
    private let finishLock = NSLock()

    static func begin() async throws -> LaneConsoleCapture {
        await gate.acquire()
        do { return try LaneConsoleCapture() }
        catch { await gate.release(); throw error }
    }

    private init() throws {
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else { throw POSIXError(.EIO) }
        guard fcntl(pipeFDs[0], F_SETFD, FD_CLOEXEC) == 0,
              fcntl(pipeFDs[1], F_SETFD, FD_CLOEXEC) == 0 else {
            pipeFDs.forEach { _ = Darwin.close($0) }
            throw POSIXError(.EIO)
        }
        savedOutput = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 6)
        savedError = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 6)
        writeDescriptor = pipeFDs[1]
        guard savedOutput >= 0, savedError >= 0 else {
            pipeFDs.forEach { _ = Darwin.close($0) }
            if savedOutput >= 0 { Darwin.close(savedOutput) }
            if savedError >= 0 { Darwin.close(savedError) }
            finished = true; ownsGate = false; writeDescriptor = -1
            throw POSIXError(.EIO)
        }
        if dup2(writeDescriptor, STDOUT_FILENO) < 0 || dup2(writeDescriptor, STDERR_FILENO) < 0 {
            _ = dup2(savedOutput, STDOUT_FILENO); _ = dup2(savedError, STDERR_FILENO)
            Darwin.close(savedOutput); Darwin.close(savedError)
            pipeFDs.forEach { _ = Darwin.close($0) }
            finished = true; ownsGate = false; writeDescriptor = -1
            throw POSIXError(.EIO)
        }
        let state = self.state
        let done = self.done
        let reader = pipeFDs[0]
        Thread {
            defer { Darwin.close(reader); done.signal() }
            var buffer = [UInt8](repeating: 0, count: 4_096)
            while true {
                let count = Darwin.read(reader, &buffer, buffer.count)
                if count < 0 && errno == EINTR { continue }
                if count <= 0 { break }
                state.lock.withLock {
                    if state.bytes.count + count > 4 << 20 { state.overflow = true }
                    else { state.bytes.append(contentsOf: buffer.prefix(count)) }
                }
            }
        }.start()
    }

    deinit {
        _ = try? finishSync()
        if takeGate() { Task { await Self.gate.release() } }
    }

    func writeAnchor() {
        let anchor = Array("app-helper-log-capture-active\n".utf8)
        anchor.withUnsafeBytes { _ = Darwin.write(STDOUT_FILENO, $0.baseAddress, $0.count) }
    }

    func finish() async throws -> Data {
        do {
            let bytes = try finishSync()
            if takeGate() { await Self.gate.release() }
            return bytes
        } catch {
            if takeGate() { await Self.gate.release() }
            throw error
        }
    }

    private func takeGate() -> Bool {
        finishLock.withLock {
            guard ownsGate else { return false }
            ownsGate = false
            return true
        }
    }

    private func finishSync() throws -> Data {
        try finishLock.withLock {
        if !finished {
            _ = dup2(savedOutput, STDOUT_FILENO)
            _ = dup2(savedError, STDERR_FILENO)
            Darwin.close(savedOutput); Darwin.close(savedError)
            Darwin.close(writeDescriptor); writeDescriptor = -1
            finished = true
            guard done.wait(timeout: .now() + 5) == .success else { throw POSIXError(.ETIMEDOUT) }
        }
        return try state.lock.withLock {
            guard !state.overflow else { throw POSIXError(.EOVERFLOW) }
            return state.bytes
        }
        }
    }
}
