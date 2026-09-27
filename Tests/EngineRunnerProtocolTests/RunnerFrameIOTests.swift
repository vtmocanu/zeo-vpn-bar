import Darwin
@testable import EngineRunnerProtocol
import Foundation
import Testing
import VPNCore

// Frame I/O over a real socket pair: prefix checks before allocation, the
// budget charged per prefix, end of stream at every position, partial reads
// and writes, and I/O errors.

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

/// Counts SIGUSR2 deliveries; written only by the signal handler.
nonisolated(unsafe) private var signalDeliveries: Int32 = 0

/// Hands a reader thread's identity and result to the test.
private final class BlockedReader: @unchecked Sendable {
    private let condition = NSCondition()
    private var thread: pthread_t?
    private var outcome: Result<[UInt8], any Error>?

    func started(_ thread: pthread_t) {
        condition.withLock {
            self.thread = thread
            condition.broadcast()
        }
    }

    func finished(_ outcome: Result<[UInt8], any Error>) {
        condition.withLock {
            self.outcome = outcome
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

    func waitForResult() -> Result<[UInt8], any Error>? {
        condition.withLock {
            let deadline = Date(timeIntervalSinceNow: 5)
            while outcome == nil, condition.wait(until: deadline) {}
            return outcome
        }
    }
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
        let body: [UInt8] = Array("{\"body\":{},\"frameVersion\":1,\"type\":\"stop\"}".utf8)
        try RunnerFrameIO.writeFrame(SecretBytes(copying: body), to: pair.left, stream: .helperToTunnel)
        var raw = [UInt8](repeating: 0, count: 4 + body.count)
        #expect(Darwin.read(pair.right, &raw, raw.count) == raw.count)
        #expect(Array(raw.prefix(4)) == prefix(UInt32(body.count)))
        #expect(Array(raw.dropFirst(4)) == body)

        try RunnerFrameIO.writeFrame(SecretBytes(copying: body), to: pair.left, stream: .helperToTunnel)
        #expect(try read(pair.right) == body)
    }

    @Test(arguments: [RunnerStream.appToAuth, .authToApp, .helperToTunnel, .tunnelToHelper])
    func aFrameAtTheStreamCapCrossesInPieces(_ stream: RunnerStream) async throws {
        let pair = try SocketPair()
        let body = (0..<stream.maximumFrameBytes).map { UInt8(truncatingIfNeeded: $0) }
        let writer = pair.left
        // Written from another thread one small piece at a time, so the reader
        // sees partial reads of both the prefix and the body.
        let done = Task.detached {
            let bytes = prefix(UInt32(body.count)) + body
            var offset = 0
            while offset < bytes.count {
                let end = min(offset + 3, bytes.count)
                pair.send(Array(bytes[offset..<end]), on: writer)
                offset = end
            }
        }
        #expect(try read(pair.right, stream: stream) == body)
        await done.value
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

    /// A signal that interrupts a blocked read is retried, not reported
    /// (A11 item 11, T15): the handler is installed without `SA_RESTART`, so
    /// each delivery makes read(2) fail with EINTR.
    @Test
    func aSignalDuringReadIsRetried() throws {
        signalDeliveries = 0
        var action = sigaction()
        action.__sigaction_u.__sa_handler = { _ in signalDeliveries += 1 }
        action.sa_flags = 0
        sigemptyset(&action.sa_mask)
        var previous = sigaction()
        sigaction(SIGUSR2, &action, &previous)
        defer { sigaction(SIGUSR2, &previous, nil) }

        let pair = try SocketPair()
        let reader = BlockedReader()
        let thread = Thread {
            // The test harness may start threads with SIGUSR2 blocked.
            var unblock = sigset_t()
            sigemptyset(&unblock)
            sigaddset(&unblock, SIGUSR2)
            pthread_sigmask(SIG_UNBLOCK, &unblock, nil)
            reader.started(pthread_self())
            let outcome = Result { try read(pair.right) }
            reader.finished(outcome)
        }
        thread.start()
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
        #expect(signalDeliveries > 0)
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
}
