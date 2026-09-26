import Foundation
import VPNCore

/// The only code that moves runner frames between a descriptor and memory.
/// Every reader of every stream uses it, so no owner writes its own receive
/// buffer.
///
/// M1 stub: both calls throw ``RunnerProtocolError/malformedFrame``.
public enum RunnerFrameIO {
    /// Reads the 4-byte prefix, charges `budget` (throwing `limitExceeded`),
    /// and rejects N == 0 or N > `stream.maximumFrameBytes`, all before
    /// allocating; then fills one ``SecretBytesBuilder`` of capacity N with
    /// read(2), retrying EINTR. Returns the body without the prefix. End of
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
        throw RunnerProtocolError.malformedFrame
    }

    /// Writes the prefix and the body with write(2), retrying EINTR and
    /// partial writes. The body must fit the stream cap.
    public static func writeFrame(_ body: borrowing SecretBytes, to descriptor: Int32, stream: RunnerStream) throws {
        throw RunnerProtocolError.malformedFrame
    }
}
