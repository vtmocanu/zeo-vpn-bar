import Darwin
import Foundation

/// The setup's real tools: the `zeovpn` executable and the fixture executable,
/// run as child processes with no shell. Messages go to standard error. Every
/// read and wait is bounded; a child past its bound gets SIGTERM, then
/// SIGKILL, and is reaped.
public final class LiveSetupProcessTools: LiveSetupTools {
    private let zeovpnPath: String
    private let fixturePath: String
    private let readyMilliseconds: Int64
    private var fixture: Process?
    private var fixtureInput: Pipe?

    /// Reads (of at most 64 KiB each) per drain, so a child that writes
    /// without end never keeps a caller from its deadline checks.
    public static let drainReadsPerCall = 4

    /// How long a child may take to exit after its input closes or after
    /// each signal.
    static let graceMilliseconds: Int64 = 2_000

    /// `readyMilliseconds`: how long the fixture may take to print both
    /// readiness lines.
    public init(zeovpnPath: String, fixturePath: String, readyMilliseconds: Int64 = 15_000) {
        self.zeovpnPath = zeovpnPath
        self.fixturePath = fixturePath
        self.readyMilliseconds = readyMilliseconds
    }

    public func zeovpn(_ arguments: [String], milliseconds: Int64) -> LiveToolResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: zeovpnPath)
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        do { try process.run() } catch { return LiveToolResult(exit: 127, output: "") }
        try? output.fileHandleForWriting.close()
        let reader = output.fileHandleForReading.fileDescriptor
        let deadline = now() + milliseconds
        var data: [UInt8] = []
        var complete = false
        // Read until end of output, the deadline or the bound, whichever
        // comes first; never block past the deadline.
        reading: while now() < deadline {
            switch Self.readSome(reader, waitingAtMost: min(250, deadline - now())) {
            case .bytes(let chunk):
                data += chunk
                if data.count > LiveSetupLimits.maximumOutputBytes { break reading }
            case .nothingYet:
                continue
            case .end:
                complete = true
                break reading
            }
        }
        try? output.fileHandleForReading.close()
        guard complete, data.count <= LiveSetupLimits.maximumOutputBytes,
              Self.waitForExit(process, milliseconds: max(0, deadline - now())) else {
            return LiveToolResult(Self.stop(process) ? .stopped : .notReaped)
        }
        return LiveToolResult(exit: process.terminationStatus, output: String(decoding: data, as: UTF8.self))
    }

    public func startZeovpn(_ arguments: [String]) -> any LiveBackgroundTool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: zeovpnPath)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        return BackgroundProcess(process)
    }

    public func startFixture(stateDirectory: String) -> LiveFixtureStart {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: fixturePath)
        process.arguments = ["--serve-live", stateDirectory, "--stop-on-eof"]
        let input = Pipe()
        let output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        do { try process.run() } catch { return .failed(reason: "not-started", cleanedUp: true) }
        try? output.fileHandleForWriting.close()
        try? input.fileHandleForReading.close()
        fixture = process
        fixtureInput = input
        // From here on every failure stops and reaps the fixture.
        func failed(_ reason: String) -> LiveFixtureStart {
            try? output.fileHandleForReading.close()
            return .failed(reason: reason, cleanedUp: stopFixture())
        }
        let reader = output.fileHandleForReading.fileDescriptor
        let deadline = now() + readyMilliseconds
        var buffer: [UInt8] = []
        var pins: [String: String] = [:]
        while pins.count < LiveSetup.slots.count {
            guard now() < deadline else { return failed("not-ready") }
            switch Self.readSome(reader, waitingAtMost: min(250, deadline - now())) {
            case .nothingYet: continue
            case .end: return failed(process.isRunning ? "not-ready" : "exited")
            case .bytes(let chunk): buffer += chunk
            }
            while let newline = buffer.firstIndex(of: UInt8(ascii: "\n")) {
                guard newline <= 16_384 else { return failed("not-ready") }
                let line = Array(buffer[..<newline])
                buffer.removeSubrange(...newline)
                switch Self.parse(line) {
                case .ready(let slot, let pin): pins[slot] = pin
                case .failure(let reason): return failed(reason)
                case .other: continue
                }
            }
            // The bound is per line, finished or not: a single read can
            // carry both ready lines and a burst of later output.
            guard buffer.count <= 16_384 else { return failed("not-ready") }
        }
        // Later event lines are drained and discarded at each pause, so the
        // fixture never blocks on a full pipe.
        fixtureOutput = output
        return .ready(pins)
    }

    private var fixtureOutput: Pipe?

    public enum Line: Equatable { case ready(slot: String, pin: String), failure(String), other }

    /// Only the fixture's fixed tokens are read back; nothing else it prints
    /// is echoed.
    public static func parse(_ line: [UInt8]) -> Line {
        guard let object = try? JSONSerialization.jsonObject(with: Data(line)) as? [String: Any] else { return .other }
        if object["event"] as? String == "ready", let slot = object["slot"] as? String, let pin = object["pin"] as? String,
           slot.count == 1, pin.hasPrefix("pin-sha256:"), pin.utf8.count < 128 {
            return .ready(slot: slot, pin: pin)
        }
        if object["status"] as? String == "fail", let reason = object["reason"] as? String,
           reason.utf8.count < 64, reason.utf8.allSatisfy({ $0 == UInt8(ascii: "-") || (0x61...0x7a).contains($0) }) {
            return .failure(reason)
        }
        return .other
    }

    /// Closing its input stops the fixture (`--stop-on-eof`); one that does
    /// not exit in time is signalled. True once it is reaped.
    public func stopFixture() -> Bool {
        guard let process = fixture else { return true }
        try? fixtureInput?.fileHandleForWriting.close()
        let reaped = Self.waitForExit(process, milliseconds: Self.graceMilliseconds) || Self.stop(process)
        try? fixtureOutput?.fileHandleForReading.close()
        fixture = nil
        fixtureInput = nil
        fixtureOutput = nil
        return reaped
    }

    /// The fixture's process ID while it runs, for tests.
    public var fixtureProcessID: pid_t? { fixture?.processIdentifier }

    public func tell(_ text: String) {
        FileHandle.standardError.write(Data((text + "\n").utf8))
    }

    public func pause(milliseconds: Int64) {
        usleep(useconds_t(clamping: milliseconds * 1_000))
        if let fd = fixtureOutput?.fileHandleForReading.fileDescriptor {
            // A bounded amount per pause, so a fixture that writes without
            // end cannot keep the caller from its deadline checks.
            _ = Self.drainReady(fd)
        }
    }

    public func now() -> Int64 { SystemMonotonicClock().milliseconds() }

    // MARK: Bounded process handling

    enum Read { case bytes([UInt8]), nothingYet, end }

    /// One read of at most 64 KiB, waiting at most `milliseconds` for data.
    static func readSome(_ fd: Int32, waitingAtMost milliseconds: Int64) -> Read {
        var ready = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let waited = poll(&ready, 1, Int32(clamping: max(0, milliseconds)))
        if waited < 0 { return errno == EINTR ? .nothingYet : .end }
        guard waited > 0 else { return .nothingYet }
        var chunk = [UInt8](repeating: 0, count: 65_536)
        let count = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        if count < 0 { return errno == EINTR || errno == EAGAIN ? .nothingYet : .end }
        return count == 0 ? .end : .bytes(Array(chunk.prefix(count)))
    }

    public struct Drained: Sendable, Equatable {
        public var bytes: [UInt8] = []
        public var reads = 0
        public var ended = false
    }

    /// What is ready on `fd` now, without waiting: at most
    /// ``drainReadsPerCall`` reads, then it returns even if more is ready.
    public static func drainReady(_ fd: Int32) -> Drained {
        var drained = Drained()
        while drained.reads < drainReadsPerCall {
            switch readSome(fd, waitingAtMost: 0) {
            case .nothingYet: return drained
            case .end:
                drained.ended = true
                return drained
            case .bytes(let chunk):
                drained.bytes += chunk
                drained.reads += 1
            }
        }
        return drained
    }

    /// True once the process has exited (Foundation reaps it).
    static func waitForExit(_ process: Process, milliseconds: Int64) -> Bool {
        let deadline = SystemMonotonicClock().milliseconds() + milliseconds
        while process.isRunning {
            guard SystemMonotonicClock().milliseconds() < deadline else { return false }
            usleep(10_000)
        }
        return true
    }

    /// SIGTERM, then SIGKILL, each with a bounded wait. True once reaped.
    static func stop(_ process: Process) -> Bool {
        guard process.isRunning else { return true }
        kill(process.processIdentifier, SIGTERM)
        if waitForExit(process, milliseconds: graceMilliseconds) { return true }
        kill(process.processIdentifier, SIGKILL)
        return waitForExit(process, milliseconds: graceMilliseconds)
    }
}

/// A `zeovpn connect` running in the background. Its error stream is drained
/// a bounded amount whenever it is asked about, so the child rarely blocks on
/// a full pipe and a child that writes without end never stalls the caller;
/// at most 64 lines of at most 1 KiB are kept.
private final class BackgroundProcess: LiveBackgroundTool {
    private let process: Process
    private let started: Bool
    private let errors = Pipe()
    private var pending: [UInt8] = []
    private var lines: [String] = []
    private var ended = false

    init(_ process: Process) {
        self.process = process
        process.standardError = errors
        started = (try? process.run()) != nil
        try? errors.fileHandleForWriting.close()
    }

    deinit { try? errors.fileHandleForReading.close() }

    func exitStatus() -> Int32? {
        guard started else { return 127 }
        drain()
        return process.isRunning ? nil : process.terminationStatus
    }

    func errorLines() -> [String] {
        drain()
        return lines
    }

    func stop() -> Bool {
        guard started else { return true }
        return LiveSetupProcessTools.stop(process)
    }

    private func drain() {
        guard started, !ended else { return }
        let drained = LiveSetupProcessTools.drainReady(errors.fileHandleForReading.fileDescriptor)
        ended = drained.ended
        pending += drained.bytes
        // One pass over the bytes, one removal at the end.
        var start = 0
        while let newline = pending[start...].firstIndex(of: UInt8(ascii: "\n")) {
            if lines.count < 64 { lines.append(String(decoding: pending[start..<newline].prefix(1_024), as: UTF8.self)) }
            start = newline + 1
        }
        pending.removeFirst(start)
        if pending.count > 1_024 { pending.removeAll() }
    }
}
