import AppControl
import Darwin
import Foundation
import Testing

@Suite("Control frames: length cap, early close and deadlines", .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlFrameIOTests {
    @Test("a frame written then read arrives intact, including an empty body")
    func roundTrip() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }
        let body = Data("hello".utf8)
        try ControlFrameIO.write(body, to: a, deadline: .after(seconds: 1))
        try ControlFrameIO.write(Data(), to: a, deadline: .after(seconds: 1))
        #expect(try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1)) == body)
        #expect(try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1)).isEmpty)
    }

    @Test("a length prefix over the cap is refused as tooLarge before any body byte is read")
    func lengthOverCap() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }
        try writeRaw(lengthPrefix(17) + Array("abc".utf8), to: a)
        #expect(throws: ControlIOError.tooLarge) {
            try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1))
        }
        // The body bytes are still unread in the socket.
        var buffer = [UInt8](repeating: 0, count: 8)
        let received = buffer.withUnsafeMutableBytes { recv(b, $0.baseAddress!, 8, 0) }
        #expect(received == 3)
        #expect(Array(buffer.prefix(3)) == Array("abc".utf8))
    }

    @Test("half a frame then close is closed(atBoundary: false)")
    func halfFrameThenClose() throws {
        let (a, b) = try makeSocketPair()
        defer { close(b) }
        try writeRaw(lengthPrefix(10) + Array("abc".utf8), to: a)
        hangUp(a)
        #expect(throws: ControlIOError.closed(atBoundary: false)) {
            try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1))
        }
    }

    @Test("half a length prefix then close is closed(atBoundary: false)")
    func halfPrefixThenClose() throws {
        let (a, b) = try makeSocketPair()
        defer { close(b) }
        try writeRaw([0, 0], to: a)
        hangUp(a)
        #expect(throws: ControlIOError.closed(atBoundary: false)) {
            try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1))
        }
    }

    @Test("close with nothing sent is closed(atBoundary: true)")
    func closeAtBoundary() throws {
        let (a, b) = try makeSocketPair()
        defer { close(b) }
        hangUp(a)
        #expect(throws: ControlIOError.closed(atBoundary: true)) {
            try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1))
        }
    }

    @Test("no data times out at the deadline instead of hanging")
    func readTimesOut() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }
        let start = Date()
        #expect(throws: ControlIOError.timedOut) {
            try ControlFrameIO.read(from: b, maximumBytes: 16, deadline: .after(seconds: 1))
        }
        let elapsed = Date().timeIntervalSince(start)
        #expect(elapsed >= 0.9)
        #expect(elapsed < 2.0)
    }

    @Test("a write the peer never drains times out at the deadline")
    func writeTimesOut() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }
        let big = Data(repeating: 0x41, count: 4 * 1024 * 1024)
        let start = Date()
        #expect(throws: ControlIOError.timedOut) {
            try ControlFrameIO.write(big, to: a, deadline: .after(seconds: 1))
        }
        #expect(Date().timeIntervalSince(start) < 2.0)
    }

    /// Whether a write fails after only the peer closed depends on whether a
    /// process spawned by a concurrent test inherited the peer's descriptor,
    /// so the writer's own side is shut too: the property under test is the
    /// mapping of EPIPE to closed without SIGPIPE.
    @Test("a write on a closed connection is closed, not a signal")
    func writeToClosedPeer() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a) }
        hangUp(b)
        shutdown(a, SHUT_WR)
        #expect(throws: ControlIOError.closed(atBoundary: false)) {
            try ControlFrameIO.write(Data("x".utf8), to: a, deadline: .after(seconds: 1))
        }
    }

    // MARK: Review round 1

    @Test("a frame trickling in byte by byte still times out at its absolute deadline")
    func tricklingFrameTimesOut() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a) }  // b is closed below, once its writer has stopped
        let bytes = lengthPrefix(16) + Array(repeating: UInt8(0x61), count: 16)
        let writer = BackgroundRun {
            for var byte in bytes {
                // Raw and unchecked: the reader hangs up partway on purpose.
                guard Darwin.send(b, &byte, 1, 0) == 1 else { return }
                Thread.sleep(forTimeInterval: 0.2)
            }
        }
        let start = Date()
        #expect(throws: ControlIOError.timedOut) {
            try ControlFrameIO.read(from: a, maximumBytes: 64, deadline: .after(seconds: 1))
        }
        #expect(Date().timeIntervalSince(start) < 1.6)
        // Shut down first, so the writer's next send fails and it stops;
        // close only after it has. Closing under a running writer let its
        // next send reach whatever socket reused the number, in a parallel
        // test.
        shutdown(b, SHUT_RDWR)
        let stopped = writer.wait(seconds: 2)
        #expect(stopped)
        if stopped { close(b) }  // a writer still running keeps the number
    }

    @Test("a follow read waits indefinitely for a frame to start, then gives the frame its own deadline")
    func idleThenFrameDeadline() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }
        let writer = BackgroundRun {
            Thread.sleep(forTimeInterval: 1.5)
            var half: [UInt8] = [0, 0]  // half a length prefix, then a stall
            _ = Darwin.send(b, &half, 2, 0)
        }
        let start = Date()
        #expect(throws: ControlIOError.timedOut) {
            try ControlFrameIO.read(from: a, maximumBytes: 64, idle: .never, frameSeconds: 1)
        }
        let elapsed = Date().timeIntervalSince(start)
        #expect(elapsed > 2.3 && elapsed < 3.5)
        #expect(writer.wait(seconds: 2))
    }
}
