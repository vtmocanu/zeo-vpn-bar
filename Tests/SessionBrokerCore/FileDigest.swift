import CryptoKit
import Darwin
import Foundation

/// Checks a file against its manifest entry: a regular file reached without
/// following a final symlink, of exactly the recorded size, with the recorded
/// SHA-256. This is copy integrity only; ownership and mode are the stager's
/// checks. The stager verifies the staged destination copy, the bytes it
/// executes, not only the source.
public enum FileDigest {
    public enum Failure: Error, Equatable, Sendable {
        case open(Int32)
        case notRegularFile
        case sizeMismatch(expected: Int, actual: Int)
        case digestMismatch
        case read(Int32)
    }

    static let chunkBytes = 64 * 1024

    public static func verify(path: String, against entry: ManifestEntry) throws {
        // O_NONBLOCK so a FIFO with no writer cannot hang the open; the
        // fstat below then refuses anything but a regular file. The flag may
        // stay set because it has no effect on regular files; their reads can
        // still wait (slow storage, for example).
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw Failure.open(errno) }
        defer { close(fd) }
        try verify(descriptor: fd, against: entry)
    }

    /// Reads from the descriptor's current offset to end of file.
    public static func verify(descriptor fd: Int32, against entry: ManifestEntry) throws {
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw Failure.read(errno) }
        guard info.st_mode & S_IFMT == S_IFREG else { throw Failure.notRegularFile }
        guard Int(info.st_size) == entry.size else {
            throw Failure.sizeMismatch(expected: entry.size, actual: Int(info.st_size))
        }
        // Hash what is actually read, and read one byte past the size so a
        // file that grows after the fstat is still caught. Defensive only: no
        // test covers it, because growth between fstat and read cannot be
        // staged deterministically (a mutation reading exactly `size` bytes
        // passes the suite).
        let (digest, count) = try sha256(descriptor: fd, limit: entry.size + 1)
        guard count == entry.size else { throw Failure.sizeMismatch(expected: entry.size, actual: count) }
        guard digest == entry.sha256 else { throw Failure.digestMismatch }
    }

    /// The lowercase hex SHA-256 of at most `limit` bytes, and how many were read.
    public static func sha256(descriptor fd: Int32, limit: Int) throws -> (String, Int) {
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: chunkBytes)
        var total = 0
        while total < limit {
            let want = min(chunkBytes, limit - total)
            let got = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, want) }
            if got < 0 {
                if errno == EINTR { continue }
                throw Failure.read(errno)
            }
            if got == 0 { break }
            buffer.withUnsafeBytes { hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[..<got])) }
            total += got
        }
        return (hasher.finalize().map { String(format: "%02x", $0) }.joined(), total)
    }
}
