import Darwin
import Foundation

/// Why a frame could not be read or written.
public enum ControlIOError: Error, Equatable, Sendable {
    /// The deadline passed first.
    case timedOut
    /// The peer closed the connection before a whole frame arrived (or, with
    /// `atBoundary`, before any byte of the next frame).
    case closed(atBoundary: Bool)
    /// The length prefix exceeded the cap for this direction.
    case tooLarge
    /// A system call failed with this errno.
    case posix(Int32)
}

/// An absolute deadline on the monotonic clock.
public struct ControlDeadline: Sendable {
    let uptimeNanoseconds: UInt64

    public static func after(seconds: Int) -> ControlDeadline {
        ControlDeadline(uptimeNanoseconds: DispatchTime.now().uptimeNanoseconds + UInt64(seconds) * 1_000_000_000)
    }

    public static let never = ControlDeadline(uptimeNanoseconds: .max)

    /// Whichever of the two passes first.
    public static func earliest(_ a: ControlDeadline, _ b: ControlDeadline) -> ControlDeadline {
        a.uptimeNanoseconds <= b.uptimeNanoseconds ? a : b
    }

    /// Milliseconds left for `poll`, clamped to 0...Int32.max; -1 for never.
    var pollTimeout: Int32 {
        if uptimeNanoseconds == .max { return -1 }
        let now = DispatchTime.now().uptimeNanoseconds
        guard uptimeNanoseconds > now else { return 0 }
        return Int32(clamping: (uptimeNanoseconds - now) / 1_000_000)
    }

    var hasPassed: Bool {
        uptimeNanoseconds != .max && DispatchTime.now().uptimeNanoseconds >= uptimeNanoseconds
    }
}

/// Length-prefixed frames over a nonblocking stream socket: a 4-byte
/// big-endian body length, then the body. Every read and write honours an
/// absolute deadline, so a peer that stalls cannot hold a thread.
public enum ControlFrameIO {
    public static func write(_ body: Data, to fd: Int32, deadline: ControlDeadline) throws(ControlIOError) {
        let length = UInt32(body.count)
        var frame = Data([UInt8(length >> 24), UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)])
        frame.append(body)
        try writeAll(frame, to: fd, deadline: deadline)
    }

    public static func read(from fd: Int32, maximumBytes: Int, deadline: ControlDeadline) throws(ControlIOError) -> Data {
        var deadline = deadline
        return try readFrame(from: fd, maximumBytes: maximumBytes, deadline: &deadline, frameSeconds: nil)
    }

    /// Waits as long as `idle` allows for a frame to start, then gives the
    /// whole frame `frameSeconds` from its first byte.
    public static func read(
        from fd: Int32, maximumBytes: Int, idle: ControlDeadline, frameSeconds: Int
    ) throws(ControlIOError) -> Data {
        var deadline = idle
        return try readFrame(from: fd, maximumBytes: maximumBytes, deadline: &deadline, frameSeconds: frameSeconds)
    }

    /// With `frameSeconds`, the deadline is narrowed once, when the frame's
    /// first byte arrives, to the earlier of itself and `frameSeconds` from
    /// then; that one deadline covers header and body, so a frame that starts
    /// just before the caller's own deadline cannot complete after it.
    private static func readFrame(
        from fd: Int32, maximumBytes: Int, deadline: inout ControlDeadline, frameSeconds: Int?
    ) throws(ControlIOError) -> Data {
        let header = try readExactly(4, from: fd, deadline: &deadline, frameStart: true, frameSeconds: frameSeconds)
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length <= maximumBytes else { throw .tooLarge }
        if length == 0 { return Data() }
        return try readExactly(length, from: fd, deadline: &deadline, frameStart: false)
    }

    /// One nonblocking send of a whole frame, for a refusal that must never
    /// hold the caller: a partial or refused write is abandoned.
    public static func writeOnce(_ body: Data, to fd: Int32) {
        let length = UInt32(body.count)
        var frame = Data([UInt8(length >> 24), UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)])
        frame.append(body)
        _ = frame.withUnsafeBytes { raw in Darwin.send(fd, raw.baseAddress!, frame.count, 0) }
    }

    static func writeAll(_ data: Data, to fd: Int32, deadline: ControlDeadline) throws(ControlIOError) {
        var offset = 0
        while offset < data.count {
            // Checked on every pass, so partial progress or EINTR cannot
            // stretch a transfer past its deadline.
            if deadline.hasPassed { throw .timedOut }
            let written = data.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress!.advanced(by: offset), data.count - offset, 0)
            }
            if written > 0 {
                offset += written
                continue
            }
            let error = errno
            switch error {
            case EINTR: continue
            case EAGAIN: try wait(fd, for: Int16(POLLOUT), deadline: deadline)
            case EPIPE, ECONNRESET, ENOTCONN: throw .closed(atBoundary: false)
            default: throw .posix(error)
            }
        }
    }

    static func readExactly(
        _ count: Int, from fd: Int32, deadline: inout ControlDeadline, frameStart: Bool, frameSeconds: Int? = nil
    ) throws(ControlIOError) -> Data {
        var buffer = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            if deadline.hasPassed { throw .timedOut }
            let received = buffer.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress!.advanced(by: offset), count - offset, 0)
            }
            if received > 0 {
                // A follower may wait indefinitely for the next frame, but
                // once its first byte arrives the frame must complete in time.
                if frameStart, offset == 0, let seconds = frameSeconds {
                    deadline = .earliest(deadline, .after(seconds: seconds))
                }
                offset += received
                continue
            }
            if received == 0 { throw .closed(atBoundary: frameStart && offset == 0) }
            let error = errno
            switch error {
            case EINTR: continue
            case EAGAIN: try wait(fd, for: Int16(POLLIN), deadline: deadline)
            case ECONNRESET, ENOTCONN: throw .closed(atBoundary: false)
            default: throw .posix(error)
            }
        }
        return Data(buffer)
    }

    /// Waits until `fd` is ready for `events` or the deadline passes.
    static func wait(_ fd: Int32, for events: Int16, deadline: ControlDeadline) throws(ControlIOError) {
        while true {
            if deadline.hasPassed { throw .timedOut }
            var descriptor = pollfd(fd: fd, events: events, revents: 0)
            let ready = poll(&descriptor, 1, deadline.pollTimeout)
            if ready > 0 { return }
            if ready == 0 { throw .timedOut }
            let error = errno
            if error != EINTR { throw .posix(error) }
        }
    }
}
