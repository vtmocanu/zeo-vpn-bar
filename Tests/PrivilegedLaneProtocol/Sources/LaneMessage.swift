import Darwin
import Foundation

public enum LaneFramingContract {
    // Root-side parity controls keep this aligned with the helper wire cap.
    public static let maximumHelperFrameBytes = 65_536
}

public enum LaneMessageKind: UInt8, Sendable {
    case setup = 1
    case helperRequest = 2
    case helperReply = 3
    case progress = 4
    case stop = 5

    public var maximumBytes: Int {
        switch self {
        case .setup: 8_192
        case .helperRequest, .helperReply: LaneFramingContract.maximumHelperFrameBytes
        case .progress: 256
        case .stop: 0
        }
    }
}

public enum LaneMessageError: Error, Equatable {
    case malformedHeader, unknownKind, oversized, truncated, trailingBytes, ioFailure
}

/// Test-lane framing only: version/type/32-bit big-endian body length. It does
/// not decode or rewrite helper request/reply bodies. Each body is allocated
/// only after its type-specific cap is checked. A refused frame ends the caller's
/// session; there is no search for another header or resynchronization.
public struct LaneMessage: Sendable {
    public let kind: LaneMessageKind
    public let body: Data
    public static let headerBytes = 6

    public init(kind: LaneMessageKind, body: Data = Data()) throws {
        guard body.count <= kind.maximumBytes else { throw LaneMessageError.oversized }
        self.kind = kind
        self.body = body
    }

    public func encoded() -> Data {
        let length = UInt32(body.count)
        let header: [UInt8] = [1, kind.rawValue, UInt8(truncatingIfNeeded: length >> 24),
            UInt8(truncatingIfNeeded: length >> 16), UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length)]
        return Data(header) + body
    }

    private static func header(_ bytes: Data) throws -> (LaneMessageKind, Int) {
        guard bytes.count == headerBytes, bytes[0] == 1 else { throw LaneMessageError.malformedHeader }
        guard let kind = LaneMessageKind(rawValue: bytes[1]) else { throw LaneMessageError.unknownKind }
        let length = bytes[2...5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length <= kind.maximumBytes else { throw LaneMessageError.oversized }
        return (kind, Int(length))
    }

    public static func decode(_ bytes: Data) throws -> LaneMessage {
        guard bytes.count >= headerBytes else { throw LaneMessageError.truncated }
        let (kind, count) = try header(Data(bytes.prefix(headerBytes)))
        guard bytes.count >= headerBytes + count else { throw LaneMessageError.truncated }
        guard bytes.count == headerBytes + count else { throw LaneMessageError.trailingBytes }
        return try LaneMessage(kind: kind, body: Data(bytes.dropFirst(headerBytes)))
    }

    /// Blocking I/O; the caller dedicates a thread to the stream. Socket
    /// deadlines bound short reads/writes; the framing never consumes bytes
    /// beyond the single declared body. Extra stream bytes form the next header
    /// and must validate independently, rather than being silently discarded.
    public static func read(from descriptor: Int32, deadline: ContinuousClock.Instant? = nil) throws -> LaneMessage {
        let prefix = try readExactly(headerBytes, from: descriptor, deadline: deadline)
        let (kind, count) = try header(prefix)
        return try LaneMessage(kind: kind, body: readExactly(count, from: descriptor, deadline: deadline))
    }

    public func write(to descriptor: Int32) throws {
        let bytes = encoded()
        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(descriptor, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                if written < 0 && errno == EINTR { continue }
                guard written > 0 else { throw LaneMessageError.ioFailure }
                offset += written
            }
        }
    }

    /// The sender half-closes after its terminal stop. Require EOF rather than
    /// accepting a stop followed by ignored bytes; a silent peer is bounded by
    /// the configured socket receive deadline.
    public static func requireEnd(from descriptor: Int32) throws {
        var byte: UInt8 = 0
        var received: Int
        repeat { received = Darwin.read(descriptor, &byte, 1) } while received < 0 && errno == EINTR
        if received > 0 { throw LaneMessageError.trailingBytes }
        guard received == 0 else { throw LaneMessageError.ioFailure }
    }

    /// Deadline-bounded `requireEnd` that sets no socket option: a peer that
    /// already exited leaves the socket disconnected, and macOS then rejects
    /// `setsockopt` with EINVAL even though the EOF is still readable.
    public static func requireEnd(from descriptor: Int32, deadline: ContinuousClock.Instant) throws {
        var byte: UInt8 = 0
        while true {
            guard try waitReadable(descriptor, deadline: deadline) else { continue }
            let received = recv(descriptor, &byte, 1, MSG_DONTWAIT)
            if received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
            if received > 0 { throw LaneMessageError.trailingBytes }
            guard received == 0 else { throw LaneMessageError.ioFailure }
            return
        }
    }

    /// One poll slice of at most a second; throws once the deadline passes.
    private static func waitReadable(_ descriptor: Int32, deadline: ContinuousClock.Instant) throws -> Bool {
        let remaining = ContinuousClock.now.duration(to: deadline).components
        guard remaining.seconds > 0 || remaining.attoseconds > 0 else { throw LaneMessageError.ioFailure }
        let milliseconds = min(1_000, max(1, Int(remaining.seconds) * 1_000 + Int(remaining.attoseconds / 1_000_000_000_000_000)))
        var socket = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        let ready = Darwin.poll(&socket, 1, Int32(milliseconds))
        if ready < 0 && errno == EINTR { return false }
        guard ready >= 0 else { throw LaneMessageError.ioFailure }
        return ready > 0
    }

    private static func readExactly(_ count: Int, from descriptor: Int32, deadline: ContinuousClock.Instant?) throws -> Data {
        var bytes = Data(count: count)
        try bytes.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < count {
                if let deadline, try !waitReadable(descriptor, deadline: deadline) { continue }
                let received = deadline == nil
                    ? Darwin.read(descriptor, buffer.baseAddress!.advanced(by: offset), count - offset)
                    : recv(descriptor, buffer.baseAddress!.advanced(by: offset), count - offset, MSG_DONTWAIT)
                if received < 0 && errno == EINTR { continue }
                if deadline != nil && received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { continue }
                guard received != 0 else { throw LaneMessageError.truncated }
                guard received > 0 else { throw LaneMessageError.ioFailure }
                offset += received
            }
        }
        return bytes
    }

    public static func configureSocket(_ descriptor: Int32, timeoutSeconds: Int = 15) throws {
        var timeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        var on: Int32 = 1
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0
        else { throw LaneMessageError.ioFailure }
    }

    public static func selfTest() throws {
        try GatewayEnding.selfTest()
        let valid = try LaneMessage(kind: .setup, body: Data("fixture".utf8))
        let decoded = try decode(valid.encoded())
        guard decoded.kind == valid.kind, decoded.body == valid.body else { throw LaneMessageError.ioFailure }
        let controls: [(Data, LaneMessageError)] = [
            (Data([1, 255, 0, 0, 0, 0]), .unknownKind),
            (Data([1, LaneMessageKind.progress.rawValue, 0, 0, 1, 1]), .oversized),
            (Data(valid.encoded().dropLast()), .truncated),
            (valid.encoded() + Data([0]), .trailingBytes),
        ]
        for (bytes, expected) in controls {
            do { _ = try decode(bytes); throw LaneMessageError.ioFailure }
            catch let error as LaneMessageError { guard error == expected else { throw error } }
        }
        // Exercise the actual stream reader too: send then half-close, so a
        // truncated body is EOF rather than a readiness timeout. Oversize and
        // unknown headers must fail without waiting for any declared body.
        for (bytes, expected) in controls {
            var pair: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
            defer { pair.forEach { Darwin.close($0) } }
            try configureSocket(pair[0])
            try configureSocket(pair[1])
            guard bytes.withUnsafeBytes({ Darwin.write(pair[0], $0.baseAddress, $0.count) }) == bytes.count,
                  shutdown(pair[0], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
            do {
                _ = try read(from: pair[1])
                try requireEnd(from: pair[1])
                throw LaneMessageError.ioFailure
            } catch let error as LaneMessageError {
                guard error == expected else { throw error }
            }
        }
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try configureSocket(pair[0])
        try configureSocket(pair[1])
        try valid.write(to: pair[0])
        guard shutdown(pair[0], SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
        let streamed = try read(from: pair[1])
        guard streamed.kind == valid.kind, streamed.body == valid.body else { throw LaneMessageError.ioFailure }
        try requireEnd(from: pair[1])
        // One absolute deadline spans header and body; partial input without
        // EOF cannot extend it by resetting a per-read socket timeout.
        for partial in [Data([1]), Data(valid.encoded().dropLast())] {
            var timed: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_STREAM, 0, &timed) == 0 else { throw LaneMessageError.ioFailure }
            defer { timed.forEach { Darwin.close($0) } }
            try timed.forEach { try configureSocket($0) }
            guard partial.withUnsafeBytes({ Darwin.write(timed[0], $0.baseAddress, $0.count) }) == partial.count else { throw LaneMessageError.ioFailure }
            let start = ContinuousClock.now
            do {
                _ = try read(from: timed[1], deadline: start.advanced(by: .milliseconds(30)))
                throw LaneMessageError.unknownKind
            } catch let error as LaneMessageError { guard error == .ioFailure else { throw error } }
            guard start.duration(to: .now) < .seconds(5) else { throw LaneMessageError.ioFailure }
        }
    }
}
