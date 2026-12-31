import Darwin
import Foundation

/// The runner's end of its channel to the app, from the check of what the app
/// sent until the runner has it. The helper passes it on and closes it. It
/// never reads from it, writes to it or waits for it.
///
/// It has one owner at a time: the worker that checked it, then the engine.
final class RunnerChannelEnd: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptor: Int32?

    /// Copies the descriptor so that no other program inherits it, and closes
    /// `handle` at once. Nil when the copy is not one connected stream socket
    /// of this Mac; nothing stays open then.
    ///
    /// Each call can wait without end, for example for a file on a network
    /// drive that is gone. So no lock is held here, and it does not run in the
    /// method that a connection calls.
    init?(taking handle: FileHandle) {
        let copy = fcntl(handle.fileDescriptor, F_DUPFD_CLOEXEC, 3)
        try? handle.close()
        guard copy >= 0 else { return nil }
        guard Self.isConnectedLocalStream(copy) else {
            Darwin.close(copy)
            return nil
        }
        descriptor = copy
    }

    deinit { close() }

    /// For the launch of the runner only. Nil once closed.
    func withDescriptorForLaunch<R>(_ body: (Int32) throws -> R) rethrows -> R? {
        try lock.withLock { try descriptor.map(body) }
    }

    func close() {
        lock.withLock {
            if let descriptor { Darwin.close(descriptor) }
            descriptor = nil
        }
    }

    private static func isConnectedLocalStream(_ descriptor: Int32) -> Bool {
        var facts = stat()
        guard fstat(descriptor, &facts) == 0, facts.st_mode & S_IFMT == S_IFSOCK else { return false }
        var type: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &type, &size) == 0, type == SOCK_STREAM else { return false }
        // A socket that listens or is not connected has no peer.
        var peer = sockaddr_storage()
        size = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let answer = withUnsafeMutablePointer(to: &peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(descriptor, $0, &size) }
        }
        return answer == 0 && peer.ss_family == sa_family_t(AF_UNIX)
    }
}
