import Darwin
import Foundation
import Testing

/// A bounded capture of the in-process app/helper's stdout and stderr. Runner
/// children still get /dev/null through their production/test launch actions.
/// Captures serialize through their own gate; other suites may still run.
/// Bounded, clean output is replayed so their result lines remain observable.
final class LaneConsoleCapture: @unchecked Sendable {
    enum Channel: String {
        case realFinishRefusal = "real finish refusal"
        case descriptorControls = "descriptor positive controls"
        case password = "password app/helper logs"
        case challenge = "challenge app/helper logs"
        case certificate = "certificate app/helper logs"
    }
    enum CaptureFailure: Error, CustomStringConvertible {
        case secretDetected(Channel)
        var description: String {
            switch self {
            case .secretDetected(let channel): "Secret in \(channel.rawValue)"
            }
        }
    }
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
    private var absent: [Data]
    private let channel: Channel
    // Borrowed by call-site controls; caller retains it through finish.
    private let replayDestination: Int32?
    private var ownsGate = true
    private let finishLock = NSLock()

    static func begin(absent: [Data], name: Channel, replayDestination: Int32? = nil) async throws -> LaneConsoleCapture {
        await gate.acquire()
        do { return try LaneConsoleCapture(absent: absent, name: name, replayDestination: replayDestination) }
        catch { await gate.release(); throw error }
    }

    private init(absent: [Data], name: Channel, replayDestination: Int32?) throws {
        self.absent = absent; channel = name
        self.replayDestination = replayDestination
        if let replayDestination, fcntl(replayDestination, F_GETFD) < 0 { throw POSIXError(.EBADF) }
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
        do { _ = try finishSync() } catch { Issue.record(error) }
        if takeGate() { Task { await Self.gate.release() } }
    }

    func writeAnchor() {
        let anchor = Array("app-helper-log-capture-active\n".utf8)
        anchor.withUnsafeBytes { _ = Darwin.write(STDOUT_FILENO, $0.baseAddress, $0.count) }
    }

    func addMarker(_ marker: Data) { finishLock.withLock { absent.append(marker) } }

    static func replayPayload(_ bytes: Data, absent: [Data], complete: Bool) -> Data {
        guard complete, absent.allSatisfy({ !SentinelScanner.carries(bytes, $0) }) else {
            return Data("[lane console capture withheld: incomplete or unsafe]\n".utf8)
        }
        return bytes
    }

    private static func replay(_ bytes: Data, to descriptor: Int32) {
        bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = Darwin.write(descriptor, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { return }
                offset += count
            }
        }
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
            Darwin.close(writeDescriptor); writeDescriptor = -1
            finished = true
            var safeToReplay = false
            defer {
                // Replay combined fd1/fd2 only after a bounded, passing scan.
                // Failed/incomplete capture never exposes its raw contents.
                let output = Self.replayPayload(state.lock.withLock { state.bytes }, absent: absent, complete: safeToReplay)
                Self.replay(output, to: replayDestination ?? savedOutput)
                Darwin.close(savedOutput); Darwin.close(savedError)
            }
            guard done.wait(timeout: .now() + 5) == .success else { throw POSIXError(.ETIMEDOUT) }
            let bytes = try state.lock.withLock {
                guard !state.overflow else { throw POSIXError(.EOVERFLOW) }
                return state.bytes
            }
            guard absent.allSatisfy({ !SentinelScanner.carries(bytes, $0) }) else { throw CaptureFailure.secretDetected(channel) }
            try SentinelScanner.check(bytes, absent: absent, name: channel.rawValue)
            safeToReplay = true
        }
        return try state.lock.withLock {
            guard !state.overflow else { throw POSIXError(.EOVERFLOW) }
            return state.bytes
        }
        }
    }
}
