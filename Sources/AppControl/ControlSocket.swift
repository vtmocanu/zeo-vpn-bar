import Darwin
import Foundation

/// Where the control endpoint lives: a 0700 directory owned by this user,
/// holding the socket and the ownership lock.
public struct ControlEndpointLocation: Equatable, Sendable {
    public let directory: String

    public init(directory: String) {
        self.directory = directory
    }

    public var socketPath: String { directory + "/" + ControlContract.socketName }
    public var lockPath: String { directory + "/" + ControlContract.lockName }

    /// The per-user Darwin directory (`confstr(_CS_DARWIN_USER_DIR)`). It is
    /// per user and not purged like the temporary and cache directories, and
    /// its length does not depend on the user name. Nil if it is unavailable.
    public static func standard() -> ControlEndpointLocation? {
        let size = confstr(_CS_DARWIN_USER_DIR, nil, 0)
        guard size > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard confstr(_CS_DARWIN_USER_DIR, &buffer, size) == size else { return nil }
        var base = String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        while base.hasSuffix("/") { base.removeLast() }
        guard base.hasPrefix("/") else { return nil }
        return ControlEndpointLocation(directory: base + "/" + ControlContract.directoryName)
    }
}

/// Why the endpoint could not be opened or reached.
public enum ControlSocketError: Error, Equatable, Sendable {
    /// Another process already owns the endpoint.
    case alreadyServed
    /// Nothing is listening (no socket, or a stale one).
    case notListening
    /// The directory, socket or peer is not owned by this user or not
    /// private, so it is not used.
    case untrusted
    /// The listener's backlog is full.
    case busy
    /// The socket path does not fit `sun_path`.
    case pathTooLong
    /// A system call failed with this errno.
    case posix(Int32)
}

/// POSIX helpers shared by the listener and the client.
enum ControlPOSIX {
    static func makeAddress(_ path: String) throws(ControlSocketError) -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard bytes.count < capacity else { throw .pathTooLong }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return address
    }

    static func makeSocket() throws(ControlSocketError) -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw .posix(errno) }
        do {
            try configure(fd)
        } catch {
            close(fd)
            throw error
        }
        return fd
    }

    /// Close-on-exec, nonblocking, and no SIGPIPE on writes to a closed peer.
    static func configure(_ fd: Int32) throws(ControlSocketError) {
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw .posix(errno) }
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw .posix(errno) }
        var on: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw .posix(errno)
        }
    }

    /// Whether the connected peer runs as this process's effective user.
    static func peerIsSameUser(_ fd: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0 else { return false }
        return uid == geteuid()
    }

    /// Creates the directory 0700 if it is missing, then requires a real
    /// directory (not a symlink) owned by this user with mode 0700.
    static func preparePrivateDirectory(_ path: String) throws(ControlSocketError) {
        if mkdir(path, 0o700) != 0, errno != EEXIST { throw .posix(errno) }
        try requirePrivateDirectory(path)
    }

    static func requirePrivateDirectory(_ path: String) throws(ControlSocketError) {
        var status = stat()
        guard lstat(path, &status) == 0 else {
            if errno == ENOENT { throw .notListening }
            throw .posix(errno)
        }
        guard (status.st_mode & S_IFMT) == S_IFDIR,
              status.st_uid == geteuid(),
              (status.st_mode & 0o777) == 0o700
        else {
            throw .untrusted
        }
    }
}

/// The app's end of the endpoint. Opening it takes an exclusive lock that is
/// held until ``close()``, so only one process serves the endpoint; a stale
/// socket is removed only under that lock and only if it is this user's
/// socket.
public final class ControlListener: @unchecked Sendable {
    public let location: ControlEndpointLocation
    /// The listening socket; nonblocking.
    public let fd: Int32
    private let lockFD: Int32
    private let lock = NSLock()
    private var closed = false

    public init(location: ControlEndpointLocation) throws(ControlSocketError) {
        self.location = location
        try ControlPOSIX.preparePrivateDirectory(location.directory)
        let lockFD = open(location.lockPath, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lockFD >= 0 else { throw .posix(errno) }
        var ok = false
        defer {
            if !ok {
                // Our own description only: unlocking it never touches
                // another process's lock.
                flock(lockFD, LOCK_UN)
                Darwin.close(lockFD)
            }
        }
        if flock(lockFD, LOCK_EX | LOCK_NB) != 0 {
            if errno == EWOULDBLOCK { throw .alreadyServed }
            throw .posix(errno)
        }
        try Self.removeStaleSocket(at: location.socketPath)
        var address = try ControlPOSIX.makeAddress(location.socketPath)
        let fd = try ControlPOSIX.makeSocket()
        defer { if !ok { Darwin.close(fd) } }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0 else { throw .posix(errno) }
        // The directory is already private; this narrows the socket itself.
        guard chmod(location.socketPath, 0o600) == 0, listen(fd, 8) == 0 else {
            let error = errno
            unlink(location.socketPath)
            throw .posix(error)
        }
        self.fd = fd
        self.lockFD = lockFD
        ok = true
    }

    /// Unlinks the socket, closes it, and releases the lock. Idempotent.
    public func close() {
        let shouldClose = lock.withLock {
            defer { closed = true }
            return !closed
        }
        guard shouldClose else { return }
        unlink(location.socketPath)
        Darwin.close(fd)
        // Unlocking releases the lock on the open file description itself,
        // even if a child process spawned elsewhere in this process
        // inherited a duplicate before close-on-exec took effect.
        flock(lockFD, LOCK_UN)
        Darwin.close(lockFD)
    }

    deinit { close() }

    /// Accepts one pending connection, if any. Returns nil when none is
    /// pending. The returned descriptor is configured like the listener's.
    public func accept() throws(ControlSocketError) -> Int32? {
        while true {
            let connection = Darwin.accept(fd, nil, nil)
            if connection >= 0 {
                do {
                    try ControlPOSIX.configure(connection)
                } catch {
                    Darwin.close(connection)
                    throw error
                }
                return connection
            }
            switch errno {
            case EINTR: continue
            case EAGAIN, ECONNABORTED: return nil
            default: throw .posix(errno)
            }
        }
    }

    /// Ends a connection for its peer even if another process inherited a
    /// duplicate of the descriptor (macOS has no atomic close-on-exec for
    /// `socket` or `accept`), then closes it.
    public static func closeConnection(_ fd: Int32) {
        shutdown(fd, SHUT_RDWR)
        Darwin.close(fd)
    }

    /// Whether the peer of an accepted connection is this user.
    public static func peerIsSameUser(_ fd: Int32) -> Bool { ControlPOSIX.peerIsSameUser(fd) }

    private static func removeStaleSocket(at path: String) throws(ControlSocketError) {
        var status = stat()
        guard lstat(path, &status) == 0 else {
            if errno == ENOENT { return }
            throw .posix(errno)
        }
        guard (status.st_mode & S_IFMT) == S_IFSOCK, status.st_uid == geteuid() else { throw .untrusted }
        guard unlink(path) == 0 || errno == ENOENT else { throw .posix(errno) }
    }
}

/// The tool's end: connects and checks the listener runs as this user.
public enum ControlConnector {
    public static func connect(to location: ControlEndpointLocation) throws(ControlSocketError) -> Int32 {
        try ControlPOSIX.requirePrivateDirectory(location.directory)
        var address = try ControlPOSIX.makeAddress(location.socketPath)
        let fd = try ControlPOSIX.makeSocket()
        var ok = false
        defer { if !ok { close(fd) } }
        while true {
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            if result == 0 { break }
            switch errno {
            case EINTR: continue
            case ENOENT, ECONNREFUSED: throw .notListening
            case EAGAIN, EINPROGRESS:
                // A Unix socket connect does not complete asynchronously; a
                // full listen backlog reports EAGAIN.
                throw .busy
            default: throw .posix(errno)
            }
        }
        guard ControlPOSIX.peerIsSameUser(fd) else { throw .untrusted }
        ok = true
        return fd
    }
}
