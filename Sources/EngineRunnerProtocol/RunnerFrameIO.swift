import Darwin
import Foundation
import VPNCore

/// The only code that moves runner frames between a descriptor and memory.
/// Every reader of every stream uses it, so no owner writes its own receive
/// buffer.
public enum RunnerFrameIO {
    /// The fixed staging buffer between read(2) and the frame's builder:
    /// allocated once per frame, wiped with `memset_s` after every read and
    /// freed before return. It never grows.
    static let readChunkBytes = 4_096

    /// Reads the 4-byte prefix, charges `budget` (throwing `limitExceeded`),
    /// and rejects N == 0 or N > `stream.maximumFrameBytes`, all before
    /// allocating; then reads the body with read(2), retrying EINTR, through
    /// the fixed staging buffer (``readChunkBytes``, wiped after each read)
    /// into one ``SecretBytesBuilder`` of capacity N. Returns the body without
    /// the prefix. End of
    /// file before a complete frame throws `endOfStream`; other read errors
    /// throw `ioFailure`.
    ///
    /// Blocking: callers run it only on a dedicated thread per stream, never
    /// on Swift's cooperative pool.
    public static func readFrame(
        from descriptor: Int32,
        stream: RunnerStream,
        budget: inout RunnerStreamBudget
    ) throws -> SecretBytes {
        var prefix: UInt32 = 0
        try withUnsafeMutableBytes(of: &prefix) { buffer in
            try readFully(descriptor, into: buffer.baseAddress!, count: EngineRunnerProtocolContract.lengthPrefixBytes)
        }
        try budget.charge()
        let length = Int(UInt32(bigEndian: prefix))
        guard (1...stream.maximumFrameBytes).contains(length) else {
            throw RunnerProtocolError.frameLengthInvalid
        }

        var builder = try SecretBytesBuilder(capacity: length)
        let scratchBytes = min(length, readChunkBytes)
        let scratch = UnsafeMutableRawPointer.allocate(byteCount: scratchBytes, alignment: 1)
        defer {
            _ = memset_s(scratch, scratchBytes, 0, scratchBytes)
            scratch.deallocate()
        }
        while builder.count < length {
            let wanted = min(scratchBytes, length - builder.count)
            let received = try readSome(descriptor, into: scratch, count: wanted)
            try builder.append(contentsOf: UnsafeRawBufferPointer(start: scratch, count: received))
            _ = memset_s(scratch, scratchBytes, 0, received)
        }
        return builder.finish()
    }

    /// Writes the prefix and the body with write(2), retrying EINTR and
    /// partial writes. The body must be 1...`stream.maximumFrameBytes` bytes
    /// (`frameLengthInvalid` otherwise, before anything is written). The
    /// prefix and body are written separately, so the body is never copied.
    ///
    /// It first makes sure `SO_NOSIGPIPE` is set on the descriptor, setting it
    /// when it is not, so a peer that has gone away yields
    /// `ioFailure(errno: EPIPE)` instead of a SIGPIPE that would end the
    /// writing process. If the option cannot be read or set, nothing is
    /// written and the call throws `ioFailure` with that call's errno: EBADF
    /// or ENOTSOCK for a descriptor that is not a socket, and EINVAL for a
    /// socket whose peer has already closed (measured on macOS 26).
    public static func writeFrame(_ body: borrowing SecretBytes, to descriptor: Int32, stream: RunnerStream) throws {
        let length = body.count
        guard (1...stream.maximumFrameBytes).contains(length) else {
            throw RunnerProtocolError.frameLengthInvalid
        }
        try suppressSIGPIPE(descriptor)
        var prefix = UInt32(length).bigEndian
        try withUnsafeBytes(of: &prefix) { try writeFully(descriptor, $0) }
        try body.withUnsafeBytes { try writeFully(descriptor, $0) }
    }

    // MARK: Descriptor loops

    private static func suppressSIGPIPE(_ descriptor: Int32) throws {
        var current: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &current, &size) == 0 else {
            throw RunnerProtocolError.ioFailure(errno: errno)
        }
        guard current == 0 else { return }
        var on: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw RunnerProtocolError.ioFailure(errno: errno)
        }
    }

    /// Fills exactly `count` bytes; end of file first is `endOfStream`.
    private static func readFully(_ descriptor: Int32, into destination: UnsafeMutableRawPointer, count: Int) throws {
        var filled = 0
        while filled < count {
            filled += try readSome(descriptor, into: destination + filled, count: count - filled)
        }
    }

    /// One successful read(2) of 1...`count` bytes, retrying EINTR.
    private static func readSome(_ descriptor: Int32, into destination: UnsafeMutableRawPointer, count: Int) throws -> Int {
        while true {
            let result = Darwin.read(descriptor, destination, count)
            if result > 0 { return result }
            if result == 0 { throw RunnerProtocolError.endOfStream }
            let error = errno
            if error == EINTR { continue }
            throw RunnerProtocolError.ioFailure(errno: error)
        }
    }

    private static func writeFully(_ descriptor: Int32, _ bytes: UnsafeRawBufferPointer) throws {
        guard let base = bytes.baseAddress else { return }
        var written = 0
        while written < bytes.count {
            let result = Darwin.write(descriptor, base + written, bytes.count - written)
            if result > 0 {
                written += result
                continue
            }
            let error = result == 0 ? EIO : errno
            if error == EINTR { continue }
            throw RunnerProtocolError.ioFailure(errno: error)
        }
    }
}
