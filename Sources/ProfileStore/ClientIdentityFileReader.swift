import Darwin
import Foundation
import VPNCore

/// Reads a client identity file (an encrypted PKCS#12 copy) into move-only
/// storage, for import and for the connect-time read.
///
/// The open does not follow a symbolic link at the last component and does not
/// wait on a FIFO; only a regular file is read. The size cap is charged on the
/// bytes actually read, never on the size `fstat` reports: at most one byte
/// past the cap is read before the file is refused. The bytes go straight into
/// a fixed-capacity ``SecretBytesBuilder`` through one chunk buffer that is
/// wiped before it is freed; no `Data` or array holds them.
enum ClientIdentityFileReader {
    private static let chunkBytes = 4_096

    static func read(at url: URL) throws -> SecretBytes {
        let cap = ClientIdentityContract.maximumFileBytes
        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else {
                errno = EINVAL
                return -1
            }
            return open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        }
        if fd < 0 {
            let code = errno
            switch code {
            case ENOENT: throw ClientIdentityError.fileNotFound
            case ELOOP: throw ClientIdentityError.notRegularFile
            default: throw ClientIdentityError.readFailed(code: code)
            }
        }
        defer { close(fd) }

        var status = stat()
        guard fstat(fd, &status) == 0 else { throw ClientIdentityError.readFailed(code: errno) }
        guard (status.st_mode & S_IFMT) == S_IFREG else { throw ClientIdentityError.notRegularFile }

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
