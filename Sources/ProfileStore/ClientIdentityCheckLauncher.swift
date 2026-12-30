import Darwin
import Foundation
import VPNCore

/// The parent side of a separate check. The file and its passphrase go only
/// through a socket, never through arguments, the environment or a file.
///
/// A child that crashes, hangs or answers anything but one complete reply
/// followed by a normal exit gives `checkDidNotFinish`. The child is always
/// reaped before this returns.
struct ClientIdentityCheckLauncher: ClientIdentityValidating {
    var executable: URL?
    /// Longer than any file inside the iteration limit needs.
    var timeout: Duration = .seconds(30)
    var didSpawn: (@Sendable (pid_t) -> Void)?

    var isAvailable: Bool { PKCS12Validation.isAvailable }

    /// Blocks its thread for as long as the child runs, as the check itself
    /// did. Cancelling the calling task ends the child.
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        guard contents.count <= ClientIdentityContract.maximumFileBytes else { throw ClientIdentityError.fileTooLarge }
        guard passphrase.count <= ClientIdentityContract.maximumPassphraseBytes else { throw ClientIdentityError.passphraseTooLong }
        guard let executable else { throw ClientIdentityError.checkDidNotFinish }
        try Task.checkCancellation()
        let deadline = ContinuousClock.now.advanced(by: timeout)
        var child = try Self.spawn(executable)
        didSpawn?(child.processID)
        defer { child.end() }

        try child.send(count: contents.count, until: deadline)
        try child.send(count: passphrase.count, until: deadline)
        try contents.withUnsafeBytes { try child.send($0, until: deadline) }
        try passphrase.withUnsafeBytes { try child.send($0, until: deadline) }
        guard shutdown(child.socket, SHUT_WR) == 0 else { throw ClientIdentityError.checkDidNotFinish }
        let answer = try child.receive(limit: ClientIdentityCheckReply.maximumBytes, until: deadline)
        guard try child.exitedNormally(until: deadline), let reply = ClientIdentityCheckReply(decoding: answer) else {
            throw ClientIdentityError.checkDidNotFinish
        }
        return try reply.details()
    }

    // MARK: The child

    private struct Child {
        let processID: pid_t
        let socket: Int32
        private var reaped = false

        init(processID: pid_t, socket: Int32) {
            self.processID = processID
            self.socket = socket
        }

        func send(count: Int, until deadline: ContinuousClock.Instant) throws {
            var value = UInt32(count).bigEndian
            try withUnsafeBytes(of: &value) { try send($0, until: deadline) }
        }

        func send(_ bytes: UnsafeRawBufferPointer, until deadline: ContinuousClock.Instant) throws {
            var done = 0
            while done < bytes.count {
                try wait(for: POLLOUT, until: deadline)
                let count = Darwin.write(socket, bytes.baseAddress! + done, bytes.count - done)
                if count < 0, errno == EINTR || errno == EAGAIN { continue }
                guard count > 0 else { throw ClientIdentityError.checkDidNotFinish }
                done += count
            }
        }

        /// Everything up to the end of the stream; more than `limit` bytes
        /// is an error.
        func receive(limit: Int, until deadline: ContinuousClock.Instant) throws -> Data {
            var answer = Data()
            var buffer = [UInt8](repeating: 0, count: 4_096)
            while true {
                try wait(for: POLLIN, until: deadline)
                let count = Darwin.read(socket, &buffer, buffer.count)
                if count < 0, errno == EINTR || errno == EAGAIN { continue }
                guard count >= 0 else { throw ClientIdentityError.checkDidNotFinish }
                if count == 0 { return answer }
                answer.append(contentsOf: buffer[..<count])
                guard answer.count <= limit else { throw ClientIdentityError.checkDidNotFinish }
            }
        }

        mutating func exitedNormally(until deadline: ContinuousClock.Instant) throws -> Bool {
            var status: Int32 = 0
            while true {
                let result = waitpid(processID, &status, WNOHANG)
                if result == processID {
                    reaped = true
                    return status == 0
                }
                if result < 0, errno != EINTR {
                    reaped = true
                    return false
                }
                try Self.checkTime(deadline)
                usleep(5_000)
            }
        }

        mutating func end() {
            close(socket)
            guard !reaped else { return }
            kill(processID, SIGKILL)
            var status: Int32 = 0
            while waitpid(processID, &status, 0) < 0, errno == EINTR {}
            reaped = true
        }

        private func wait(for events: Int32, until deadline: ContinuousClock.Instant) throws {
            while true {
                try Self.checkTime(deadline)
                var entry = pollfd(fd: socket, events: Int16(events), revents: 0)
                let ready = poll(&entry, 1, 50)
                if ready > 0 { return }
                if ready < 0, errno != EINTR { throw ClientIdentityError.checkDidNotFinish }
            }
        }

        private static func checkTime(_ deadline: ContinuousClock.Instant) throws {
            try Task.checkCancellation()
            guard ContinuousClock.now < deadline else { throw ClientIdentityError.checkDidNotFinish }
        }
    }

    private static func spawn(_ executable: URL) throws -> Child {
        let failure = ClientIdentityError.checkDidNotFinish
        var sockets: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { throw failure }
        // Above the child's fixed descriptors, so that setting one up cannot
        // close the other.
        for index in sockets.indices {
            let moved = fcntl(sockets[index], F_DUPFD_CLOEXEC, 10)
            close(sockets[index])
            sockets[index] = moved
        }
        let (parent, child) = (sockets[0], sockets[1])
        var keepsParent = false
        defer {
            if child >= 0 { close(child) }
            if parent >= 0, !keepsParent { close(parent) }
        }
        var on: Int32 = 1
        guard parent >= 0, child >= 0,
              setsockopt(parent, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0,
              fcntl(parent, F_SETFL, O_NONBLOCK) == 0
        else { throw failure }

        var actions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw failure }
        defer { posix_spawn_file_actions_destroy(&actions) }
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else { throw failure }
        defer { posix_spawnattr_destroy(&attributes) }
        var mask = sigset_t()
        var defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL)
        sigdelset(&defaults, SIGSTOP)
        let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
        guard posix_spawn_file_actions_adddup2(&actions, child, 0) == 0,
              posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, child, ClientIdentityCheckProcess.replyDescriptor) == 0,
              posix_spawnattr_setflags(&attributes, flags) == 0,
              posix_spawnattr_setsigmask(&attributes, &mask) == 0,
              posix_spawnattr_setsigdefault(&attributes, &defaults) == 0
        else { throw failure }

        let path = strdup(executable.path)
        let mode = strdup(ClientIdentityCheckProcess.argument)
        defer {
            free(path)
            free(mode)
        }
        guard let path, let mode else { throw failure }
        var arguments: [UnsafeMutablePointer<CChar>?] = [path, mode, nil]
        var environment: [UnsafeMutablePointer<CChar>?] = [nil]
        var processID: pid_t = 0
        guard posix_spawn(&processID, path, &actions, &attributes, &arguments, &environment) == 0 else { throw failure }
        keepsParent = true
        return Child(processID: processID, socket: parent)
    }
}
