#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol

/// Measurement 18: the lane's one reader of the synthetic gateway's channel
/// once the tunnel is up. It records each in-tunnel DNS receipt with the
/// lane's CLOCK_MONOTONIC_RAW microseconds, and whether the answer cap was
/// reached. Anything else on the channel, or a message cut short, marks the
/// log malformed. It ends at a clean end of stream (the fixture exiting
/// after the lane's stop) or when the channel fails.
final class FixtureReceiptLog: @unchecked Sendable {
    struct Receipt: Equatable {
        let nonce: String
        let at: Int64
    }
    private let lock = NSLock()
    private var receipts: [Receipt] = []
    private var exhausted = false
    private var malformed = false
    private var ended = false
    private let done = DispatchSemaphore(value: 0)

    /// Starts the reader thread; call once, after `tunnel-established`.
    func start(_ descriptor: Int32, lifetime: Duration = .seconds(600)) {
        let deadline = ContinuousClock.now.advanced(by: lifetime)
        Thread { [self] in
            defer { lock.withLock { ended = true }; done.signal() }
            do {
                while try !Self.atEnd(descriptor, deadline: deadline) {
                    let message = try LaneMessage.read(from: descriptor, deadline: deadline)
                    let at = Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000)
                    guard message.kind == .progress, let receipt = FixtureDNSReceipt.decode(message.body) else {
                        lock.withLock { malformed = true }
                        return
                    }
                    lock.withLock {
                        switch receipt {
                        case .answered(let nonce): receipts.append(Receipt(nonce: nonce, at: at))
                        case .exhausted: exhausted = true
                        }
                    }
                }
            } catch {
                lock.withLock { malformed = true }
            }
        }.start()
    }

    /// True at a clean end of stream between messages.
    private static func atEnd(_ descriptor: Int32, deadline: ContinuousClock.Instant) throws -> Bool {
        while true {
            var input = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let left = deadline - ContinuousClock.now
            guard left > .zero else { throw LaneMessageError.ioFailure }
            let result = poll(&input, 1, 250)
            if result < 0 { if errno == EINTR { continue }; throw LaneMessageError.ioFailure }
            guard result > 0 else { continue }
            var byte: UInt8 = 0
            let peeked = recv(descriptor, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
            if peeked < 0 { if errno == EINTR || errno == EAGAIN { continue }; throw LaneMessageError.ioFailure }
            return peeked == 0
        }
    }

    /// Waits for the reader to end, up to `timeout`; false if it has not.
    func join(timeout: Duration = .seconds(10)) -> Bool {
        let milliseconds = Int(timeout.components.seconds * 1_000)
        return done.wait(timeout: .now() + .milliseconds(milliseconds)) == .success
    }

    var snapshot: (receipts: [Receipt], exhausted: Bool, malformed: Bool, ended: Bool) {
        lock.withLock { (receipts, exhausted, malformed, ended) }
    }

    static func selfTest() throws {
        struct Failed: Error {}
        func pair() throws -> (Int32, Int32) {
            var fds: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw Failed() }
            return (fds[0], fds[1])
        }
        // Receipts and the exhausted token, then a clean end.
        let (read, write) = try pair()
        defer { close(read) }
        let log = FixtureReceiptLog()
        log.start(read)
        try LaneMessage(kind: .progress, body: FixtureDNSReceipt.answered(nonce: "n0123456789abcdef").body).write(to: write)
        try LaneMessage(kind: .progress, body: FixtureDNSReceipt.exhausted.body).write(to: write)
        close(write)
        guard log.join() else { throw Failed() }
        let clean = log.snapshot
        guard clean.receipts.map(\.nonce) == ["n0123456789abcdef"], clean.exhausted, !clean.malformed, clean.ended else {
            throw Failed()
        }
        // Each malformed input marks the log and stops reading.
        let malformedInputs: [Data] = [
            try LaneMessage(kind: .progress, body: Data("tunnel-established".utf8)).encoded(),
            try LaneMessage(kind: .progress, body: Data("dns-query:n0123456789ABCDEF".utf8)).encoded(),
            try LaneMessage(kind: .setup, body: FixtureDNSReceipt.answered(nonce: "n0123456789abcdef").body).encoded(),
            // A message cut short by the end of stream.
            try LaneMessage(kind: .progress, body: FixtureDNSReceipt.exhausted.body).encoded().dropLast(3),
        ]
        for input in malformedInputs {
            let (read, write) = try pair()
            defer { close(read) }
            let log = FixtureReceiptLog()
            log.start(read)
            _ = input.withUnsafeBytes { Darwin.write(write, $0.baseAddress, $0.count) }
            close(write)
            guard log.join(), log.snapshot.malformed, log.snapshot.receipts.isEmpty else { throw Failed() }
        }
    }
}
#endif
