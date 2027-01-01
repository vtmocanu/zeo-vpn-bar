import Darwin
@testable import EngineRunnerProtocol
import Foundation
import Testing
import VPNCore

// Frame I/O over a real socket pair: prefix checks before allocation, the
// budget charged per prefix, end of stream at every position, partial reads
// and writes (including a write cut short by a signal), SIGPIPE suppression,
// and I/O errors.

/// A connected stream socket pair with SIGPIPE suppressed on both ends.
private final class SocketPair: @unchecked Sendable {
    let left: Int32
    let right: Int32
    private var closed: Set<Int32> = []

    init() throws {
        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else { throw POSIXError(.EIO) }
        left = descriptors[0]
        right = descriptors[1]
        var on: Int32 = 1
        for descriptor in descriptors {
            setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    func close(_ descriptor: Int32) {
        guard closed.insert(descriptor).inserted else { return }
        Darwin.close(descriptor)
    }

    /// Writes raw bytes without framing.
    func send(_ bytes: [UInt8], on descriptor: Int32) {
        bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let result = Darwin.write(descriptor, buffer.baseAddress! + offset, buffer.count - offset)
                guard result > 0 else { return }
                offset += result
            }
        }
    }

    deinit {
        close(left)
        close(right)
    }
}

/// Counts SIGUSR2 deliveries without shared memory: the handler writes one
/// byte to a non-blocking pipe (write(2) is async-signal-safe) and the test
/// counts the bytes, so the count is free of data races. Created before the
/// handler is installed, so the handler never runs its initializer.
private let deliveryPipe: (read: Int32, write: Int32) = {
    var descriptors: [Int32] = [-1, -1]
    _ = pipe(&descriptors)
    for descriptor in descriptors { _ = fcntl(descriptor, F_SETFL, O_NONBLOCK) }
    return (descriptors[0], descriptors[1])
}()

/// Reads and counts every delivery byte queued so far.
private func drainDeliveries() -> Int {
    var total = 0
    var buffer = [UInt8](repeating: 0, count: 64)
    while true {
        let count = Darwin.read(deliveryPipe.read, &buffer, buffer.count)
        guard count > 0 else { return total }
        total += count
    }
}

/// Runs `body` on its own thread with SIGUSR2 unblocked (the test harness may
/// start threads with it blocked) and hands the thread and its result to the
/// test, which signals the thread while it is blocked. The thread stays alive
/// after `body` returns until `release()`, so a signal sent late never
/// reaches an exited (or reused) thread.
private final class SignalledThread<Value: Sendable>: @unchecked Sendable {
    private let condition = NSCondition()
    private var thread: pthread_t?
    private var outcome: Result<Value, any Error>?
    private var released = false

    init(_ body: @escaping @Sendable () throws -> Value) {
        Thread {
            var unblock = sigset_t()
            sigemptyset(&unblock)
            sigaddset(&unblock, SIGUSR2)
            pthread_sigmask(SIG_UNBLOCK, &unblock, nil)
            self.condition.withLock {
                self.thread = pthread_self()
                self.condition.broadcast()
            }
            let result = Result { try body() }
            self.condition.withLock {
                self.outcome = result
                self.condition.broadcast()
                let deadline = Date(timeIntervalSinceNow: 30)
                while !self.released, self.condition.wait(until: deadline) {}
            }
        }.start()
    }

    var isFinished: Bool { condition.withLock { outcome != nil } }

    func release() {
        condition.withLock {
            released = true
            condition.broadcast()
        }
    }

    func waitForThread() -> pthread_t? {
        condition.withLock {
            let deadline = Date(timeIntervalSinceNow: 5)
            while thread == nil, condition.wait(until: deadline) {}
            return thread
        }
    }

    func waitForResult() -> Result<Value, any Error>? {
        condition.withLock {
            let deadline = Date(timeIntervalSinceNow: 5)
            while outcome == nil, condition.wait(until: deadline) {}
            return outcome
        }
    }
}

/// Installs a SIGUSR2 handler without `SA_RESTART`, so each delivery makes a
/// blocked read(2) or write(2) return early, and clears the delivery count;
/// returns the restorer.
private func installInterruptingHandler() -> () -> Void {
    _ = drainDeliveries()
    var action = sigaction()
    action.__sigaction_u.__sa_handler = { _ in
        var byte: UInt8 = 1
        _ = Darwin.write(deliveryPipe.write, &byte, 1)
    }
    action.sa_flags = 0
    sigemptyset(&action.sa_mask)
    var previous = sigaction()
    sigaction(SIGUSR2, &action, &previous)
    return { sigaction(SIGUSR2, &previous, nil) }
}

/// Bytes queued for reading on socket `descriptor` (SO_NREAD).
private func queuedBytes(_ descriptor: Int32) -> Int32 {
    var count: Int32 = 0
    var size = socklen_t(MemoryLayout<Int32>.size)
    _ = getsockopt(descriptor, SOL_SOCKET, SO_NREAD, &count, &size)
    return count
}

private func prefix(_ length: UInt32) -> [UInt8] {
    [UInt8(length >> 24), UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
}

private func read(_ descriptor: Int32, stream: RunnerStream = .tunnelToHelper) throws -> [UInt8] {
    var budget = RunnerStreamBudget()
    return try RunnerFrameIO.readFrame(from: descriptor, stream: stream, budget: &budget).withUnsafeBytes { Array($0) }
}

@Suite("Runner protocol: frame I/O")
struct RunnerFrameIOTests {
    @Test
    func aFrameRoundTripsWithABigEndianPrefix() throws {
        let pair = try SocketPair()
        let body: [UInt8] = Array("{\"body\":{},\"frameVersion\":3,\"type\":\"stop\"}".utf8)
        try RunnerFrameIO.writeFrame(SecretBytes(copying: body), to: pair.left, stream: .helperToTunnel)
        var raw = [UInt8](repeating: 0, count: 4 + body.count)
        #expect(Darwin.read(pair.right, &raw, raw.count) == raw.count)
        #expect(Array(raw.prefix(4)) == prefix(UInt32(body.count)))
        #expect(Array(raw.dropFirst(4)) == body)

        try RunnerFrameIO.writeFrame(SecretBytes(copying: body), to: pair.left, stream: .helperToTunnel)
        #expect(try read(pair.right) == body)
    }

    @Test(arguments: [RunnerStream.appToAuth, .authToApp, .helperToTunnel, .tunnelToHelper])
    func aFrameAtTheStreamCapCrossesInPieces(_ stream: RunnerStream) throws {
        let pair = try SocketPair()
        let body = (0..<stream.maximumFrameBytes).map { UInt8(truncatingIfNeeded: $0) }
        let writer = pair.left
        // Written from another thread one small piece at a time, so the reader
        // sees partial reads of both the prefix and the body. It is no task: the
        // readers block, and one for each stream can hold every thread of the
        // shared pool, so a writer that needs one of them would never start.
        // Whichever side ends early shuts its end down, so the other one does
        // not wait for it. The closure keeps the pair open until then.
        defer { shutdown(pair.right, SHUT_RDWR) }
        Thread.detachNewThread {
            defer { shutdown(writer, SHUT_WR) }
            let bytes = prefix(UInt32(body.count)) + body
            var offset = 0
            while offset < bytes.count {
                let end = min(offset + 3, bytes.count)
                pair.send(Array(bytes[offset..<end]), on: writer)
                offset = end
            }
        }
        #expect(try read(pair.right, stream: stream) == body)
    }

    /// The budget counts frames, not bytes, so frames as large as the stream
    /// takes pass as long as the burst lasts.
    @Test
    func aBurstOfTheLargestFramesPasses() throws {
        let pair = try SocketPair()
        let body = [UInt8](repeating: 0x61, count: RunnerStream.tunnelToHelper.maximumFrameBytes)
        let writer = pair.left, burst = EngineRunnerProtocolContract.streamFrameBurst
        defer { shutdown(pair.right, SHUT_RDWR) }
        Thread.detachNewThread {
            defer { shutdown(writer, SHUT_WR) }
            for _ in 0...burst { pair.send(prefix(UInt32(body.count)) + body, on: writer) }
        }
        // A clock that stands still: nothing comes back into the budget.
        let start = ContinuousClock.now
        var budget = RunnerStreamBudget(now: { start })
        for _ in 0..<burst {
            #expect(try RunnerFrameIO.readFrame(from: pair.right, stream: .tunnelToHelper, budget: &budget).count == body.count)
        }
        #expect(throws: RunnerProtocolError.limitExceeded) {
            _ = try RunnerFrameIO.readFrame(from: pair.right, stream: .tunnelToHelper, budget: &budget)
        }
    }

    @Test
    func theLengthIsCheckedBeforeAnyBodyIsRead() throws {
        let pair = try SocketPair()
        // A huge declared length with no body: refused at once, not after waiting.
        pair.send(prefix(.max), on: pair.left)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) { _ = try read(pair.right) }
        pair.send(prefix(0), on: pair.left)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) { _ = try read(pair.right) }
        pair.send(prefix(UInt32(RunnerStream.tunnelToHelper.maximumFrameBytes + 1)), on: pair.left)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) { _ = try read(pair.right) }
        // Each stream has its own cap.
        pair.send(prefix(UInt32(RunnerStream.helperToTunnel.maximumFrameBytes + 1)), on: pair.left)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) { _ = try read(pair.right, stream: .helperToTunnel) }
    }

    @Test
    func theBudgetIsChargedWhenThePrefixIsRead() throws {
        let pair = try SocketPair()
        var budget = RunnerStreamBudget(framesPerSecond: 1, burst: 1, now: { .now })
        // A refused length still spends the token.
        pair.send(prefix(0), on: pair.left)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) {
            _ = try RunnerFrameIO.readFrame(from: pair.right, stream: .tunnelToHelper, budget: &budget)
        }
        pair.send(prefix(2) + Array("{}".utf8), on: pair.left)
        #expect(throws: RunnerProtocolError.limitExceeded) {
            _ = try RunnerFrameIO.readFrame(from: pair.right, stream: .tunnelToHelper, budget: &budget)
        }
    }

    @Test(arguments: [0, 2, 4, 6])
    func endOfFileBeforeACompleteFrameIsEndOfStream(_ bytesSent: Int) throws {
        let pair = try SocketPair()
        let bytes = prefix(4) + Array("{}{}".utf8)
        pair.send(Array(bytes.prefix(bytesSent)), on: pair.left)
        pair.close(pair.left)
        #expect(throws: RunnerProtocolError.endOfStream) { _ = try read(pair.right) }
    }

    @Test
    func writeRefusesAnEmptyOrOversizedBodyBeforeWriting() throws {
        let pair = try SocketPair()
        // Non-blocking, so a writer that let an oversized body through fails
        // fast instead of waiting on a peer that never reads (A11 item 12, T24).
        _ = fcntl(pair.left, F_SETFL, fcntl(pair.left, F_GETFL) | O_NONBLOCK)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: []), to: pair.left, stream: .helperToTunnel)
        }
        let oversized = [UInt8](repeating: 0x20, count: RunnerStream.helperToTunnel.maximumFrameBytes + 1)
        #expect(throws: RunnerProtocolError.frameLengthInvalid) {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: oversized), to: pair.left, stream: .helperToTunnel)
        }
        // Nothing reached the peer.
        pair.close(pair.left)
        #expect(throws: RunnerProtocolError.endOfStream) { _ = try read(pair.right) }
    }

    @Test
    func descriptorErrorsAreIOFailures() throws {
        var budget = RunnerStreamBudget()
        #expect(throws: RunnerProtocolError.ioFailure(errno: EBADF)) {
            _ = try RunnerFrameIO.readFrame(from: -1, stream: .tunnelToHelper, budget: &budget)
        }
        #expect(throws: RunnerProtocolError.ioFailure(errno: EBADF)) {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: [0x7B, 0x7D]), to: -1, stream: .helperToTunnel)
        }
        let pair = try SocketPair()
        pair.close(pair.right)
        #expect(throws: RunnerProtocolError.ioFailure(errno: EPIPE)) {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: [0x7B, 0x7D]), to: pair.left, stream: .helperToTunnel)
        }
    }

    /// A16 item 15: the writer sets SO_NOSIGPIPE itself. With no option preset
    /// and the peer gone, macOS refuses to set it (EINVAL), so nothing is
    /// written; with it preset the write reports EPIPE (above). Either way
    /// this process is still running to check it.
    @Test
    func aClosedPeerWithoutTheOptionIsRefusedNotSIGPIPE() throws {
        var descriptors: [Int32] = [0, 0]
        #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0)
        defer { Darwin.close(descriptors[0]) }
        Darwin.close(descriptors[1])
        var option: Int32 = -1
        var size = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(descriptors[0], SOL_SOCKET, SO_NOSIGPIPE, &option, &size)
        #expect(option == 0)
        #expect(throws: RunnerProtocolError.ioFailure(errno: EINVAL)) {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: [0x7B, 0x7D]), to: descriptors[0], stream: .helperToTunnel)
        }
    }

    /// The option is set on a live socket that lacks it, before the first
    /// write.
    @Test
    func theWriterSetsTheOptionOnALiveSocket() throws {
        var descriptors: [Int32] = [0, 0]
        #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0)
        defer {
            Darwin.close(descriptors[0])
            Darwin.close(descriptors[1])
        }
        try RunnerFrameIO.writeFrame(SecretBytes(copying: [0x7B, 0x7D]), to: descriptors[0], stream: .helperToTunnel)
        var option: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(descriptors[0], SOL_SOCKET, SO_NOSIGPIPE, &option, &size)
        #expect(option != 0)
        #expect(try read(descriptors[1], stream: .helperToTunnel) == [0x7B, 0x7D])
    }

    /// A descriptor on which SO_NOSIGPIPE cannot be set gets nothing written.
    @Test
    func aDescriptorThatCannotSuppressSIGPIPEIsRefused() throws {
        var descriptors: [Int32] = [0, 0]
        #expect(pipe(&descriptors) == 0)
        defer {
            Darwin.close(descriptors[0])
            Darwin.close(descriptors[1])
        }
        #expect(throws: RunnerProtocolError.ioFailure(errno: ENOTSOCK)) {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: [0x7B, 0x7D]), to: descriptors[1], stream: .helperToTunnel)
        }
        _ = fcntl(descriptors[0], F_SETFL, O_NONBLOCK)
        var byte: UInt8 = 0
        #expect(Darwin.read(descriptors[0], &byte, 1) == -1)
        #expect(errno == EAGAIN)
    }
}

/// Both tests install a process-wide SIGUSR2 handler, so they run one at a
/// time (A16 item 16).
@Suite("Runner protocol: frame I/O under signals", .serialized)
struct RunnerFrameIOSignalTests {
    /// A signal that interrupts a blocked read is retried, not reported
    /// (A11 item 11, T15).
    @Test
    func aSignalDuringReadIsRetried() throws {
        let restore = installInterruptingHandler()
        defer { restore() }
        let pair = try SocketPair()
        let reader = SignalledThread { try read(pair.right) }
        defer { reader.release() }
        let target = try #require(reader.waitForThread())
        usleep(50_000)
        for _ in 0..<6 {
            pthread_kill(target, SIGUSR2)
            usleep(10_000)
        }
        let body = Array("{}".utf8)
        pair.send(prefix(UInt32(body.count)) + body, on: pair.left)
        let outcome = try #require(reader.waitForResult())
        #expect(try outcome.get() == body)
        // The handler ran, so read(2) really was interrupted.
        #expect(drainDeliveries() > 0)
    }

    /// A signal that cuts a blocked write short keeps what was written and
    /// writes the rest (A16 item 16, reviewer's recipe; A22 item 25): a
    /// cap-sized body with no reader fills the socket buffer, the test
    /// confirms part of the frame is queued while the writer is still blocked
    /// before it signals, the signal makes write(2) return a partial count,
    /// and the frame still arrives whole.
    @Test
    func aSignalDuringWriteKeepsThePartialWrite() throws {
        let restore = installInterruptingHandler()
        defer { restore() }
        let pair = try SocketPair()
        let body = (0..<RunnerStream.helperToTunnel.maximumFrameBytes).map { UInt8(truncatingIfNeeded: $0 &* 7) }
        let frameBytes = Int32(body.count + EngineRunnerProtocolContract.lengthPrefixBytes)
        let writerDescriptor = pair.left
        let writer = SignalledThread {
            try RunnerFrameIO.writeFrame(SecretBytes(copying: body), to: writerDescriptor, stream: .helperToTunnel)
        }
        defer { writer.release() }
        let target = try #require(writer.waitForThread())
        // A partial write is in progress: some of the frame is queued, not
        // all of it, and the writer has not returned.
        let deadline = Date(timeIntervalSinceNow: 5)
        while queuedBytes(pair.right) == 0, Date() < deadline { usleep(5_000) }
        usleep(50_000)
        let queued = queuedBytes(pair.right)
        #expect(queued > 0)
        #expect(queued < frameBytes)
        #expect(!writer.isFinished)
        for _ in 0..<6 where !writer.isFinished {
            pthread_kill(target, SIGUSR2)
            usleep(10_000)
        }
        #expect(drainDeliveries() > 0)
        // Drain. A writer that took a partial write for a whole one finishes
        // early; closing its end then ends the read instead of hanging it.
        let readerDescriptor = pair.right
        let reader = SignalledThread { try read(readerDescriptor, stream: .helperToTunnel) }
        defer { reader.release() }
        let written = try #require(writer.waitForResult())
        try written.get()
        pair.close(pair.left)
        let outcome = try #require(reader.waitForResult())
        #expect(try outcome.get() == body)
    }
}
