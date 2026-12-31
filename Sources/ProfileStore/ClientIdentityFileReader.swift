import Darwin
import Foundation
import VPNCore

/// Reads the files of an OpenVPN import.
public enum OpenVPNFileReader {
    /// Reads a file that the user chose for an import, by the rules of
    /// ``ClientIdentityFileReader``.
    public static func read(at url: URL, maximumBytes: Int) throws -> SecretBytes {
        try ClientIdentityFileReader.read(at: url, cap: maximumBytes)
    }
}

/// Reads a client identity file (an encrypted PKCS#12 copy) into move-only
/// storage, for import and for the connect-time read.
///
/// The open does not follow a symbolic link at the file and does not wait on
/// a FIFO; only a regular file is read. The size cap is charged on the
/// bytes actually read, never on the size `fstat` reports: at most one byte
/// past the cap is read before the file is refused. The bytes go straight into
/// a fixed-capacity ``SecretBytesBuilder`` through one chunk buffer that is
/// wiped before it is freed; no `Data` or array holds them.
enum ClientIdentityFileReader {
    private static let chunkBytes = 4_096

    /// Reads a file named by path: an import source the user chose.
    static func read(at url: URL, cap: Int = ClientIdentityContract.maximumFileBytes) throws -> SecretBytes {
        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else {
                errno = EINVAL
                return -1
            }
            return Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        }
        let file = try checked(openResult: fd, openError: errno)
        defer { close(file) }
        return try read(file, cap: cap)
    }

    /// Reads `name` inside `directory`, opened as in ``open(inDirectory:name:)``.
    static func read(inDirectory directory: URL, name: String) throws -> SecretBytes {
        let file = try open(inDirectory: directory, name: name)
        defer { close(file) }
        return try read(file)
    }

    /// Opens the regular file `name` inside `directory` without following a
    /// symbolic link at either: the directory is opened
    /// `O_DIRECTORY | O_NOFOLLOW` and the file is opened relative to it. The
    /// caller closes the descriptor.
    static func open(inDirectory directory: URL, name: String) throws -> Int32 {
        let directoryFD = try openDirectory(directory, missing: ClientIdentityError.fileNotFound) {
            ClientIdentityError.readFailed(code: $0)
        }
        defer { close(directoryFD) }
        let fd = openat(directoryFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        return try checked(openResult: fd, openError: errno)
    }

    /// Whether `name` inside `directory` still is the file open as `file`.
    /// Notices a removal or a replacement, not bytes changed in place.
    static func isCurrent(_ file: Int32, inDirectory directory: URL, name: String) throws -> Bool {
        let directoryFD = try openDirectory(directory, missing: ClientIdentityError.fileNotFound) {
            ClientIdentityError.readFailed(code: $0)
        }
        defer { close(directoryFD) }
        var held = stat()
        guard fstat(file, &held) == 0 else { throw ClientIdentityError.readFailed(code: errno) }
        var named = stat()
        guard fstatat(directoryFD, name, &named, AT_SYMLINK_NOFOLLOW) == 0 else {
            let code = errno
            if code == ENOENT { return false }
            throw ClientIdentityError.readFailed(code: code)
        }
        return held.st_dev == named.st_dev && held.st_ino == named.st_ino
    }

    /// Opens a directory without following a symbolic link at its path;
    /// `missing` is thrown for ENOENT and `failure(errno)` for anything else,
    /// including a symbolic link (reported as ENOTDIR on macOS 26).
    static func openDirectory(
        _ directory: URL,
        missing: Error,
        failure: (Int32) -> Error
    ) throws -> Int32 {
        let fd = directory.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else {
                errno = EINVAL
                return -1
            }
            return Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        }
        if fd < 0 {
            let code = errno
            throw code == ENOENT ? missing : failure(code)
        }
        return fd
    }

    /// The descriptor of an open that succeeded on a regular file; anything
    /// else is closed and refused.
    private static func checked(openResult fd: Int32, openError: Int32) throws -> Int32 {
        if fd < 0 {
            switch openError {
            case ENOENT: throw ClientIdentityError.fileNotFound
            case ELOOP: throw ClientIdentityError.notRegularFile
            default: throw ClientIdentityError.readFailed(code: openError)
            }
        }
        var status = stat()
        guard fstat(fd, &status) == 0 else {
            let code = errno
            close(fd)
            throw ClientIdentityError.readFailed(code: code)
        }
        guard (status.st_mode & S_IFMT) == S_IFREG else {
            close(fd)
            throw ClientIdentityError.notRegularFile
        }
        return fd
    }

    /// Reads an open file from its current position to its end. The caller
    /// keeps the descriptor.
    static func read(_ fd: Int32, cap: Int = ClientIdentityContract.maximumFileBytes) throws -> SecretBytes {
        var builder: SecretBytesBuilder
        do {
            builder = try SecretBytesBuilder(capacity: cap)
        } catch {
            throw ClientIdentityError.fileTooLarge
        }
        let chunk = UnsafeMutableRawBufferPointer.allocate(byteCount: chunkBytes, alignment: 1)
        defer {
            _ = memset_s(chunk.baseAddress, chunk.count, 0, chunk.count)
            chunk.deallocate()
        }

        var total = 0
        while true {
            // Never ask for more than one byte past the cap in total.
            let request = min(chunk.count, cap + 1 - total)
            let count = Darwin.read(fd, chunk.baseAddress, request)
            if count < 0 {
                let code = errno
                if code == EINTR { continue }
                throw ClientIdentityError.readFailed(code: code)
            }
            if count == 0 { break }
            total += count
            guard total <= cap else { throw ClientIdentityError.fileTooLarge }
            do {
                try builder.append(contentsOf: UnsafeRawBufferPointer(rebasing: chunk[0..<count]))
            } catch {
                throw ClientIdentityError.fileTooLarge
            }
        }
        guard total > 0 else { throw ClientIdentityError.fileEmpty }
        return builder.finish()
    }
}
