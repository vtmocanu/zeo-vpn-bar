import Darwin
import Foundation

/// The broker's JSON-lines output to the runner, on its standard output.
///
/// Every message goes through a bounded queue drained by one dedicated writer
/// thread, so a runner that stops reading never blocks the lane relay or the
/// session loop. Lane output is droppable: when the queue is full it is
/// dropped and counted, and the count is reported (`output-dropped`) ahead of
/// the next message that fits. Session messages (steps, results, the end) are
/// never dropped; there are few of them, and their lists are capped where
/// they are built. Once a write fails (the runner is gone), everything later
/// is discarded.
public final class BrokerOutput: @unchecked Sendable {
    public struct Limits: Sendable {
        public var lines: Int
        public var bytes: Int
        public init(lines: Int, bytes: Int) {
            self.lines = lines
            self.bytes = bytes
        }
        public static let production = Limits(lines: 4_096, bytes: 1 << 20)
    }

    private let fd: Int32
    private let limits: Limits
    private let condition = NSCondition()
    // Guarded by `condition`.
    private var queue: [[UInt8]] = []
    private var queuedBytes = 0
    private var dropped = 0
    private var reportedDropped = 0
    private var writing = false
    private var closed = false
    private var broken = false
    private var writtenLines = 0

    /// Writes to `fd`, which stays owned by the caller.
    public init(fd: Int32, limits: Limits = .production) {
        self.fd = fd
        self.limits = limits
        let thread = Thread { [self] in drain() }
        thread.name = "broker-output"
        thread.start()
    }

    /// A session message: always queued.
    public func send(_ fields: [String: Any]) {
        guard let line = Self.encode(fields) else { return }
        condition.lock()
        defer { condition.unlock() }
        guard !closed else { return }
        appendDropNotice()
        enqueue(line)
    }

    /// Lane output: queued only while the queue has room, else counted.
    public func sendDroppable(_ fields: [String: Any]) {
        guard let line = Self.encode(fields) else { return }
        condition.lock()
        defer { condition.unlock() }
        guard !closed else { return }
        guard queue.count < limits.lines, queuedBytes + line.count <= limits.bytes else {
            dropped += 1
            return
        }
        appendDropNotice()
        enqueue(line)
    }

    /// Lines dropped so far because the queue was full.
    public var droppedCount: Int { condition.withLock { dropped } }
    /// Lines written to the descriptor so far.
    public var written: Int { condition.withLock { writtenLines } }

    /// Stops accepting messages and waits, at most `timeout`, for the queue to
    /// drain. False if it did not (a runner that stopped reading).
    @discardableResult
    public func finish(timeout: Duration) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        appendDropNotice()
        closed = true
        condition.broadcast()
        let deadline = Date().addingTimeInterval(timeout.seconds)
        while (!queue.isEmpty || writing) && !broken && condition.wait(until: deadline) {}
        return queue.isEmpty && !writing && !broken
    }

    private func appendDropNotice() {
        guard dropped > reportedDropped, let line = Self.encode(["event": "output-dropped", "count": dropped]) else { return }
        reportedDropped = dropped
        enqueue(line)
    }

    private func enqueue(_ line: [UInt8]) {
        queue.append(line)
        queuedBytes += line.count
        condition.broadcast()
    }

    private func drain() {
        while true {
            condition.lock()
            while queue.isEmpty && !closed { condition.wait() }
            if queue.isEmpty || broken {
                condition.unlock()
                return
            }
            let line = queue.removeFirst()
            queuedBytes -= line.count
            writing = true
            condition.unlock()
            let ok = Self.writeAll(fd, line)
            condition.lock()
            writing = false
            if ok { writtenLines += 1 } else {
                broken = true
                queue.removeAll()
                queuedBytes = 0
            }
            condition.broadcast()
            condition.unlock()
        }
    }

    private static func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        var offset = 0
        while offset < bytes.count {
            let wrote = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            guard let wrote = IOCount.checked(wrote, offered: bytes.count - offset), wrote > 0 else { return false }
            offset += wrote
        }
        return true
    }

    static func encode(_ fields: [String: Any]) -> [UInt8]? {
        guard JSONSerialization.isValidJSONObject(fields),
              let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        else { return nil }
        return Array(data) + [UInt8(ascii: "\n")]
    }
}
