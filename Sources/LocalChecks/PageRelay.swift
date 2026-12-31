import Darwin
import class Foundation.NSLock
import class Foundation.Thread
import Security
import VPNCore

/// Carries the bytes of one request between Apple's TLS and a socket that is
/// bound to a VPN's tunnel (PRD #138). Apple's part cannot take over a socket that
/// is already connected, so it connects to a Unix socket of the app, and this
/// copies what comes, both ways. It reads and changes nothing in it: the server's
/// certificate is checked at the far end of it, against the typed name.
///
/// It takes one connection, only from this process, and opens no port. Nothing is
/// written to the tunnel after its period ended. All its sockets belong to one
/// thread, which closes them before anybody hears that the relay ended.
final class PageRelay: @unchecked Sendable {
    /// Why it ended.
    enum End: Equatable, Sendable {
        /// It was told to, or the app's side was closed.
        case stopped
        /// Something was to be written after the tunnel's period.
        case periodOver
        /// The server closed the connection, or it broke.
        case serverEnded
        case tooMuch
        /// This Mac did not let it work, or another program came first.
        case failed
    }

    /// All bytes of the server, certificates included. The header that follows has
    /// a limit of its own, and nothing after it is read.
    static let maximumFromServer = 256 * 1024
    /// Room for the start of TLS and one request.
    static let maximumToServer = 64 * 1024

    let path: String
    private let folder: RelayFolder
    private let tunnel: TunnelBinding
    private let server: Int32
    /// Closed by the thread once the app's connection is there.
    private var listener: Int32
    /// A byte written to the second one wakes the thread. Both under the lock.
    private var wake: [Int32]
    private let lock = NSLock()
    private var isStopping = false
    private var admission: Bool?
    private var whenDecided: (@Sendable (Bool) -> Void)?
    private var ended: End?
    private var whenEnded: CheckedContinuation<End, Never>?

    /// Takes over `server`, a connected socket that is bound to `tunnel`. Nil when
    /// this Mac does not let it listen; nothing is left behind then. Whoever gets
    /// one calls ``finish()``.
    static func start(_ server: OpenSocket, tunnel: TunnelBinding, in parent: String) -> PageRelay? {
        let descriptor = server.give()
        guard descriptor >= 0 else { return nil }
        guard let relay = PageRelay(descriptor, tunnel: tunnel, in: parent) else {
            closeAtOnce(descriptor)
            return nil
        }
        // It waits in `poll`, so it takes none of the threads that tasks share.
        Thread.detachNewThread { relay.work() }
        return relay
    }

    private init?(_ server: Int32, tunnel: TunnelBinding, in parent: String) {
        guard let folder = RelayFolder(in: parent) else { return nil }
        let listener = folder.listen()
        var wake: [Int32] = [-1, -1]
        guard listener >= 0, pipe(&wake) == 0, ([listener, server] + wake).allSatisfy(Self.prepare) else {
            for descriptor in [listener] + wake where descriptor >= 0 { close(descriptor) }
            folder.remove()
            return nil
        }
        (self.folder, self.tunnel, self.server, self.listener, self.wake) = (folder, tunnel, server, listener, wake)
        path = folder.socketPath
    }

    /// Never waits, and no child process inherits it.
    private static func prepare(_ descriptor: Int32) -> Bool {
        fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 && fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0
    }

    /// Writing to a side that is gone is an error here, not the end of the app.
    private static func ignoreBrokenPipe(_ descriptor: Int32) -> Bool {
        var on: Int32 = 1
        return setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0
    }

    /// What was not sent yet is dropped.
    private static func closeAtOnce(_ descriptor: Int32) {
        var now = linger(l_onoff: 1, l_linger: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_LINGER, &now, socklen_t(MemoryLayout<linger>.size))
        close(descriptor)
    }

    // MARK: From other threads

    /// Says once whether the connection to ``path`` is the app's own. Another
    /// program of this user could have put its own socket there; then this relay
    /// accepts nothing, and the answer comes only at its end.
    func whenAdmitted(_ answer: @escaping @Sendable (Bool) -> Void) {
        let known = lock.withLock {
            if admission == nil { whenDecided = answer }
            return admission
        }
        if let known { answer(known) }
    }

    /// Ends it without waiting.
    func stop() {
        lock.withLock {
            guard ended == nil, !isStopping else { return }
            isStopping = true
            var byte: UInt8 = 0
            write(wake[1], &byte, 1)
        }
    }

    /// Ends it, and returns when its sockets are closed and its folder is gone.
    func finish() async -> End {
        stop()
        return await withCheckedContinuation { continuation in
            let known = lock.withLock {
                if ended == nil { whenEnded = continuation }
                return ended
            }
            if let known { continuation.resume(returning: known) }
        }
    }

    // MARK: On its thread

    private func work() {
        var app: Int32 = -1
        let end = accept(&app) ?? carry(app)
        // The way into the tunnel first.
        Self.closeAtOnce(server)
        if app >= 0 { close(app) }
        stopListening()
        let (decided, finished) = lock.withLock {
            ended = end
            for descriptor in wake { close(descriptor) }
            wake = []
            defer { (whenDecided, whenEnded) = (nil, nil) }
            guard admission == nil else { return (nil as (@Sendable (Bool) -> Void)?, whenEnded) }
            admission = false
            return (whenDecided, whenEnded)
        }
        decided?(false)
        finished?.resume(returning: end)
    }

    private func stopListening() {
        guard listener >= 0 else { return }
        close(listener)
        listener = -1
        folder.remove()
    }

    /// Waits for the one connection. Nil when it is there.
    private func accept(_ app: inout Int32) -> End? {
        let wake = wake[0]
        while true {
            var entries = [pollfd(fd: wake, events: Int16(POLLIN), revents: 0), pollfd(fd: listener, events: Int16(POLLIN), revents: 0)]
            guard poll(&entries, 2, -1) > 0 else {
                if errno == EINTR { continue }
                return .failed
            }
            guard entries[0].revents == 0 else { return .stopped }
            app = Darwin.accept(listener, nil, nil)
            if app < 0, errno == EINTR || errno == EAGAIN { continue }
            break
        }
        // Whoever came, nobody else can.
        stopListening()
        var peer: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard app >= 0, getsockopt(app, SOL_LOCAL, LOCAL_PEERPID, &peer, &length) == 0, peer == getpid(),
              Self.prepare(app), Self.ignoreBrokenPipe(app), Self.ignoreBrokenPipe(server)
        else { return .failed }
        let decided = lock.withLock {
            admission = true
            defer { whenDecided = nil }
            return whenDecided
        }
        decided?(true)
        return nil
    }

    /// Copies one block at a time in each direction: the next one is read only
    /// when the last was written.
    private func carry(_ app: Int32) -> End {
        let wake = wake[0]
        var toServer = Block(limit: Self.maximumToServer), toApp = Block(limit: Self.maximumFromServer)
        var hasServerEnded = false
        while true {
            // One without anything to do is left out, or its end would wake this
            // thread again and again.
            var entries = [
                pollfd(fd: wake, events: Int16(POLLIN), revents: 0),
                Self.entry(app, reads: toServer.wantsMore, writes: !toApp.isEmpty),
                Self.entry(server, reads: toApp.wantsMore, writes: !toServer.isEmpty),
            ]
            guard poll(&entries, 3, -1) > 0 else {
                if errno == EINTR { continue }
                return .failed
            }
            guard entries[0].revents == 0 else { return hasServerEnded ? .serverEnded : .stopped }

            if entries[1].revents != 0, toServer.wantsMore {
                switch toServer.read(from: app) {
                case .done, .later: break
                case .over: return hasServerEnded ? .serverEnded : .stopped
                case .tooMuch: return .tooMuch
                }
            }
            if !toServer.isEmpty {
                var step = Block.Step.later
                guard tunnel.whileCurrent({ step = toServer.write(to: server) }) else { return .periodOver }
                // The server takes nothing more, but its answer can be here.
                if step == .over { toServer.end() }
            }
            if entries[2].revents != 0, toApp.wantsMore {
                switch toApp.read(from: server) {
                case .done, .later: break
                case .over:
                    // All before it was handed over already.
                    hasServerEnded = true
                    toServer.end()
                    toApp.end()
                    shutdown(app, SHUT_WR)
                case .tooMuch: return .tooMuch
                }
            }
            if !toApp.isEmpty, toApp.write(to: app) == .over { return .stopped }
        }
    }

    private static func entry(_ descriptor: Int32, reads: Bool, writes: Bool) -> pollfd {
        let events = (reads ? POLLIN : 0) | (writes ? POLLOUT : 0)
        return pollfd(fd: events == 0 ? -1 : descriptor, events: Int16(events), revents: 0)
    }

    /// What was read on one side and not yet written on the other.
    struct Block {
        enum Step: Equatable { case done, later, over, tooMuch }

        static let size = 16 * 1024
        private var bytes = [UInt8](repeating: 0, count: Self.size)
        private var waiting = 0..<0
        private var total = 0
        private var isOver = false
        private let limit: Int

        init(limit: Int) { self.limit = limit }

        var isEmpty: Bool { waiting.isEmpty }
        var wantsMore: Bool { isEmpty && !isOver }

        /// Nothing more goes this way.
        mutating func end() { (isOver, waiting) = (true, 0..<0) }

        /// Only when it is empty.
        mutating func read(from descriptor: Int32) -> Step {
            let count = recv(descriptor, &bytes, Self.size, 0)
            guard count > 0 else { return count < 0 && Self.isForNow(errno) ? .later : .over }
            total += count
            guard total <= limit else { return .tooMuch }
            waiting = 0..<count
            return .done
        }

        mutating func write(to descriptor: Int32) -> Step {
            let count = bytes[waiting].withUnsafeBytes { send(descriptor, $0.baseAddress, $0.count, 0) }
            guard count >= 0 else { return Self.isForNow(errno) ? .later : .over }
            waiting = (waiting.lowerBound + count)..<waiting.upperBound
            return isEmpty ? .done : .later
        }

        private static func isForNow(_ code: Int32) -> Bool { code == EAGAIN || code == EINTR }
    }
}

extension TunnelSockets {
    /// Asks for a page through this tunnel only. The connection to the server is
    /// made first, over a bound socket like every other; only then is there a
    /// relay, and Apple's part, which is told the typed name and not the address.
    ///
    /// The caller has looked at the address, and at the way other programs would
    /// take to it, as ``CheckRun`` does for a connection. No check uses this yet:
    /// the proofs of PRD #138 on a live tunnel come first.
    ///
    /// `anchors` are a test's own issuers, `folder` its own place for the socket.
    func ask(
        for site: WebsiteAddress, at address: IPAddressLiteral, anchors: [SecCertificate] = [], folder: String? = RelayFolder.parent
    ) async -> AttemptOutcome {
        let server = OpenSocket()
        let connected = await SocketOperation.run(interrupted: { ConnectOutcome.interrupted }) {
            ConnectAttempt(operation: $0, address: address, port: site.endpoint.port, tunnel: binding, heir: server)
        }
        switch connected {
        case .connected: break
        case .refused: return .refused
        case .failed: return .failed
        case .notSent: return .notSent
        case .interrupted: return .interrupted
        }
        guard let folder, let relay = PageRelay.start(server, tunnel: binding, in: folder) else { return .failed }
        let answer = await withTaskCancellationHandler {
            await WebsiteRequest.run(site, through: relay, anchors: anchors)
        } onCancel: {
            relay.stop()
        }
        let end = await relay.finish()
        // First: the end of the relay can reach Apple's part before the
        // cancellation does, and then looks like a server that went away.
        if Task.isCancelled { return .interrupted }
        // Whatever was seen, the period was over before all was sent.
        if end == .periodOver { return .notSent }
        if case .observed = answer { return answer }
        // The server had taken the connection, so it is the one that ended it.
        return end == .serverEnded || end == .tooMuch ? .observed(.noResponse) : .failed
    }
}
