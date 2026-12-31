import Darwin
import Foundation

/// Thin POSIX file primitives used by the atomic writer and loader.
///
/// Every store path is opened with `O_NOFOLLOW` so a symlink planted at a store
/// location is treated as an unreadable non-regular file rather than followed.
/// Permissions are set explicitly (never left to the umask) and failures to set
/// them are fatal to the operation (fail closed).
enum POSIXFile {
    enum ReadOutcome: Equatable {
        case missing
        case data(Data)
        case oversize(fileSize: Int)
        case notRegularFile
    }

    /// Reads a file, refusing to allocate for anything above `cap`. The open
    /// does not block, so a FIFO is refused instead of waiting for a writer.
    static func read(at url: URL, cap: Int) throws -> ReadOutcome {
        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        }
        if fd < 0 {
            let err = errno
            switch err {
            case ENOENT: return .missing
            case ELOOP: return .notRegularFile
            default: throw ProfileStoreError.ioFailure(code: err)
            }
        }
        defer { close(fd) }

        var status = stat()
        guard fstat(fd, &status) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        guard (status.st_mode & S_IFMT) == S_IFREG else { return .notRegularFile }

        let size = Int(status.st_size)
        if size > cap { return .oversize(fileSize: size) }
        if size == 0 { return .data(Data()) }

        var buffer = [UInt8](repeating: 0, count: size)
        var total = 0
        try buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            while total < size {
                let n = pread(fd, base.advanced(by: total), size - total, off_t(total))
                if n < 0 {
                    if errno == EINTR { continue }
                    throw ProfileStoreError.ioFailure(code: errno)
                }
                if n == 0 { break }
                total += n
            }
        }
        return .data(Data(buffer[0..<total]))
    }

    /// Creates a brand-new file (fails if one exists) with mode 0600, writes and
    /// fsyncs the bytes, and removes the partial file on any failure.
    static func writeNewFile(_ data: Data, to url: URL) throws {
        try data.withUnsafeBytes { bytes in
            try writeNewFile(bytes: bytes, to: url)
        }
    }

    /// ``writeNewFile(_:to:)`` for bytes held outside `Data`, such as a
    /// ``SecretBytes`` buffer. `beforeFlush` runs on the new file's descriptor
    /// once the bytes are written, so what it adds is flushed with them.
    static func writeNewFile(
        bytes: UnsafeRawBufferPointer,
        to url: URL,
        beforeFlush: (Int32) -> Void = { _ in }
    ) throws {
        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o600)
        }
        guard fd >= 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        do {
            guard fchmod(fd, 0o600) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
            try writeAll(fd: fd, bytes: bytes)
            beforeFlush(fd)
            guard fsync(fd) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
            close(fd)
        } catch {
            close(fd)
            remove(url)
            throw error
        }
    }

    static func rename(from source: URL, to destination: URL) throws {
        let result = source.withUnsafeFileSystemRepresentation { src -> Int32 in
            destination.withUnsafeFileSystemRepresentation { dst -> Int32 in
                guard let src, let dst else { return -1 }
                return Darwin.rename(src, dst)
            }
        }
        guard result == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
    }

    /// Fsyncs a directory so a rename into it is durable. `O_NOFOLLOW` refuses a
    /// symlink at the final path component.
    static func fsyncDirectory(_ url: URL) throws {
        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        }
        guard fd >= 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        let result = fsync(fd)
        close(fd)
        guard result == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
    }

    /// A real one, not a symbolic link to one.
    static func isDirectory(_ url: URL) -> Bool {
        var status = stat()
        let result = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return lstat(path, &status)
        }
        return result == 0 && (status.st_mode & S_IFMT) == S_IFDIR
    }

    /// Ensures the directory exists and is owner-only (0700), failing closed if
    /// the leaf is a symlink (not a real directory) or the permissions cannot be
    /// set.
    static func ensureDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
        )
        // Reject a symlink planted at the store directory path: lstat does not
        // follow, so a real directory must report S_IFDIR here.
        var status = stat()
        let lstatResult = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return lstat(path, &status)
        }
        guard lstatResult == 0, (status.st_mode & S_IFMT) == S_IFDIR else {
            throw ProfileStoreError.ioFailure(code: ELOOP)
        }
        let result = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return chmod(path, 0o700)
        }
        guard result == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
    }

    /// Streams a regular file's bytes into a brand-new 0600 file, regardless of
    /// size (no cap), used to retain an oversized corrupt original. Both paths
    /// are opened `O_NOFOLLOW`; a non-regular source is refused.
    static func copyFile(from source: URL, to destination: URL) throws {
        let sourceFD = source.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return open(path, O_RDONLY | O_NOFOLLOW)
        }
        guard sourceFD >= 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        defer { close(sourceFD) }

        var status = stat()
        guard fstat(sourceFD, &status) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        guard (status.st_mode & S_IFMT) == S_IFREG else {
            throw ProfileStoreError.corruptOriginalUnretainable
        }

        let destinationFD = destination.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
        }
        guard destinationFD >= 0 else { throw ProfileStoreError.ioFailure(code: errno) }
        do {
            guard fchmod(destinationFD, 0o600) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
            var buffer = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let readCount = buffer.withUnsafeMutableBytes { raw -> Int in
                    Darwin.read(sourceFD, raw.baseAddress, raw.count)
                }
                if readCount < 0 {
                    if errno == EINTR { continue }
                    throw ProfileStoreError.ioFailure(code: errno)
                }
                if readCount == 0 { break }
                try buffer.withUnsafeBytes { raw in
                    var written = 0
                    while written < readCount {
                        let n = write(destinationFD, raw.baseAddress!.advanced(by: written), readCount - written)
                        if n < 0 {
                            if errno == EINTR { continue }
                            throw ProfileStoreError.ioFailure(code: errno)
                        }
                        written += n
                    }
                }
            }
            guard fsync(destinationFD) == 0 else { throw ProfileStoreError.ioFailure(code: errno) }
            close(destinationFD)
        } catch {
            close(destinationFD)
            remove(destination)
            throw error
        }
    }

    /// Unlinks `url`. An absent file counts as removed; any other failure
    /// throws `ioFailure` with the captured `errno`.
    static func removeIfPresent(_ url: URL) throws {
        let failure = url.withUnsafeFileSystemRepresentation { path -> Int32? in
            guard let path else { return EINVAL }
            return unlink(path) == 0 ? nil : errno
        }
        if let failure, failure != ENOENT {
            throw ProfileStoreError.ioFailure(code: failure)
        }
    }

    @discardableResult
    static func remove(_ url: URL) -> Bool {
        let result = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return unlink(path)
        }
        return result == 0
    }

    private static func writeAll(fd: Int32, bytes raw: UnsafeRawBufferPointer) throws {
        guard let base = raw.baseAddress else { return }
        var total = 0
        while total < raw.count {
            let n = write(fd, base.advanced(by: total), raw.count - total)
            if n < 0 {
                if errno == EINTR { continue }
                throw ProfileStoreError.ioFailure(code: errno)
            }
            total += n
        }
    }
}
