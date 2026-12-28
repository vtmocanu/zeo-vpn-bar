import Darwin
import Foundation

/// A POSIX failure from a lease-store primitive. It carries only the `errno`
/// value and never a path, profile ID, or capability.
struct LeaseFileSystemError: Error, Equatable {
    let code: Int32
}

/// The subset of `stat` the lease store needs for ownership checks.
struct LeaseFileStatus: Equatable {
    let fileType: mode_t
    let permissions: mode_t
    let ownerUID: uid_t
    let linkCount: nlink_t

    var isDirectory: Bool { fileType == S_IFDIR }
    var isRegularFile: Bool { fileType == S_IFREG }

    init(fileType: mode_t, permissions: mode_t, ownerUID: uid_t, linkCount: nlink_t = 1) {
        self.fileType = fileType
        self.permissions = permissions
        self.ownerUID = ownerUID
        self.linkCount = linkCount
    }

    init(_ raw: stat) {
        self.init(fileType: raw.st_mode & S_IFMT, permissions: raw.st_mode & 0o7777, ownerUID: raw.st_uid, linkCount: raw.st_nlink)
    }
}

/// Descriptor-relative file primitives for the lease store.
///
/// Only `openRoot` takes a path; every other primitive is relative to an open
/// directory descriptor and refuses to follow a symlink at the final component,
/// so a lease name can never escape the store. Tests inject a wrapper that
/// delegates to the POSIX implementation and fails a chosen call.
protocol LeaseFileSystem: Sendable {
    /// Opens a directory with `O_NOFOLLOW_ANY`, so no component may be a symlink.
    func openRoot(path: String) throws -> Int32
    /// Opens `name` inside `directory` as a directory without following a symlink.
    func openDirectory(in directory: Int32, name: String) throws -> Int32
    /// `mkdirat` with the given mode. Throws `EEXIST` for an existing entry.
    func makeDirectory(in directory: Int32, name: String, mode: mode_t) throws
    /// Sets the mode of the directory `name` inside `directory`, opened without
    /// following a symlink, so the result does not depend on the umask.
    func setDirectoryMode(in directory: Int32, name: String, mode: mode_t) throws
    /// `fstatat(AT_SYMLINK_NOFOLLOW)`; `nil` when the entry does not exist.
    func status(in directory: Int32, name: String) throws -> LeaseFileStatus?
    func status(of descriptor: Int32) throws -> LeaseFileStatus
    /// Opens a file for reading without following a symlink and without
    /// blocking on a FIFO; `nil` when it does not exist. The caller checks the
    /// file type.
    func openFileForReading(in directory: Int32, name: String) throws -> Int32?
    /// Creates a brand-new file (`O_EXCL`) with the given mode for writing.
    func createFile(in directory: Int32, name: String, mode: mode_t) throws -> Int32
    /// Sets the owner and group of an open file (`fchown`).
    func changeOwner(_ descriptor: Int32, uid: uid_t, gid: gid_t) throws
    /// One `read`; returns the number of bytes read, `0` at end of file.
    func read(_ descriptor: Int32, into buffer: UnsafeMutableRawBufferPointer) throws -> Int
    /// Writes the whole buffer.
    func write(_ descriptor: Int32, bytes: UnsafeRawBufferPointer) throws
    /// Flushes a descriptor to stable storage.
    func synchronize(_ descriptor: Int32) throws
    func rename(in directory: Int32, from source: String, to destination: String) throws
    /// Removes an empty directory (`unlinkat(AT_REMOVEDIR)`, never recursive).
    func removeDirectory(in directory: Int32, name: String) throws
    func removeFile(in directory: Int32, name: String) throws
    /// Lists entry names, excluding `.` and `..`.
    func entries(in directory: Int32) throws -> [String]
    func close(_ descriptor: Int32)
}

extension LeaseFileSystem {
    /// Takes the descriptor's exclusive advisory lock without waiting; false
    /// when another process holds it. Closing the descriptor releases it.
    func tryLock(_ descriptor: Int32) -> Bool { flock(descriptor, LOCK_EX | LOCK_NB) == 0 }
}

/// The production primitives over Darwin `*at` system calls.
struct POSIXLeaseFileSystem: LeaseFileSystem {
    func openRoot(path: String) throws -> Int32 {
        try descriptor(Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC))
    }

    func openDirectory(in directory: Int32, name: String) throws -> Int32 {
        try descriptor(openat(directory, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC))
    }

    func makeDirectory(in directory: Int32, name: String, mode: mode_t) throws {
        try check(mkdirat(directory, name, mode))
    }

    func setDirectoryMode(in directory: Int32, name: String, mode: mode_t) throws {
        let fd = try openDirectory(in: directory, name: name)
        defer { Darwin.close(fd) }
        try check(fchmod(fd, mode))
    }

    func status(in directory: Int32, name: String) throws -> LeaseFileStatus? {
        var raw = stat()
        if fstatat(directory, name, &raw, AT_SYMLINK_NOFOLLOW) != 0 {
            let code = errno
            if code == ENOENT { return nil }
            throw LeaseFileSystemError(code: code)
        }
        return LeaseFileStatus(raw)
    }

    func status(of descriptor: Int32) throws -> LeaseFileStatus {
        var raw = stat()
        try check(fstat(descriptor, &raw))
        return LeaseFileStatus(raw)
    }

    func openFileForReading(in directory: Int32, name: String) throws -> Int32? {
        let fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            let code = errno
            if code == ENOENT { return nil }
            throw LeaseFileSystemError(code: code)
        }
        return fd
    }

    func createFile(in directory: Int32, name: String, mode: mode_t) throws -> Int32 {
        let fd = try descriptor(openat(
            directory,
            name,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode
        ))
        // The creation mode is filtered by the umask; set it explicitly.
        guard fchmod(fd, mode) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw LeaseFileSystemError(code: code)
        }
        return fd
    }

    func changeOwner(_ descriptor: Int32, uid: uid_t, gid: gid_t) throws {
        try check(fchown(descriptor, uid, gid))
    }

    func read(_ descriptor: Int32, into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
        guard let base = buffer.baseAddress else { return 0 }
        while true {
            let count = Darwin.read(descriptor, base, buffer.count)
            if count >= 0 { return count }
            if errno == EINTR { continue }
            throw LeaseFileSystemError(code: errno)
        }
    }

    func write(_ descriptor: Int32, bytes: UnsafeRawBufferPointer) throws {
        guard let base = bytes.baseAddress else { return }
        var offset = 0
        while offset < bytes.count {
            let count = Darwin.write(descriptor, base.advanced(by: offset), bytes.count - offset)
            if count < 0 {
                if errno == EINTR { continue }
                throw LeaseFileSystemError(code: errno)
            }
            offset += count
        }
    }

    func synchronize(_ descriptor: Int32) throws {
        if fcntl(descriptor, F_FULLFSYNC) == 0 { return }
        let code = errno
        // Some file systems do not implement F_FULLFSYNC; only then fall back.
        guard code == ENOTSUP else { throw LeaseFileSystemError(code: code) }
        try check(fsync(descriptor))
    }

    func rename(in directory: Int32, from source: String, to destination: String) throws {
        try check(renameat(directory, source, directory, destination))
    }

    func removeDirectory(in directory: Int32, name: String) throws {
        try check(unlinkat(directory, name, AT_REMOVEDIR))
    }

    func removeFile(in directory: Int32, name: String) throws {
        try check(unlinkat(directory, name, 0))
    }

    func entries(in directory: Int32) throws -> [String] {
        // fdopendir takes ownership of its descriptor, so hand it a duplicate.
        let duplicate = try descriptor(fcntl(directory, F_DUPFD_CLOEXEC, 0))
        guard let stream = fdopendir(duplicate) else {
            let code = errno
            Darwin.close(duplicate)
            throw LeaseFileSystemError(code: code)
        }
        defer { closedir(stream) }
        rewinddir(stream)
        var names: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(stream) else {
                if errno != 0 { throw LeaseFileSystemError(code: errno) }
                break
            }
            let name = withUnsafePointer(to: entry.pointee.d_name) { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) {
                    String(cString: $0)
                }
            }
            if name != "." && name != ".." {
                names.append(name)
            }
        }
        return names
    }

    func close(_ descriptor: Int32) {
        Darwin.close(descriptor)
    }

    private func descriptor(_ value: Int32) throws -> Int32 {
        guard value >= 0 else { throw LeaseFileSystemError(code: errno) }
        return value
    }

    private func check(_ result: Int32) throws {
        guard result == 0 else { throw LeaseFileSystemError(code: errno) }
    }
}
