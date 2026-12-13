import Darwin
import Foundation

/// Serves the control endpoint: one accept thread and one thread per
/// connection, each bounded by deadlines, so a stalled or slow peer holds at
/// most its own slot. Peers that are not this user are closed before any
/// byte is sent.
public final class ControlServer: @unchecked Sendable {
    public struct Limits: Sendable {
        public var maximumConnections: Int
        /// At most this many connections may follow, so a plain request
        /// always has a slot.
        public var maximumFollowers: Int
        public var requestTimeoutSeconds: Int
        /// The handler deadline for `status --refresh`, which reads the
        /// helper before answering; every other request has
        /// `requestTimeoutSeconds`.
        public var freshStatusTimeoutSeconds: Int
        public var writeTimeoutSeconds: Int
        /// How often an idle follower checks whether its peer hung up.
        public var followIdleCheckSeconds: TimeInterval

        public static let standard = Limits(
            maximumConnections: ControlContract.maximumConnections,
            maximumFollowers: ControlContract.maximumConnections - 1,
            requestTimeoutSeconds: ControlContract.requestReadTimeoutSeconds,
            writeTimeoutSeconds: ControlContract.responseWriteTimeoutSeconds,
            followIdleCheckSeconds: 0.5
        )

        public init(
            maximumConnections: Int,
            maximumFollowers: Int,
            requestTimeoutSeconds: Int,
            writeTimeoutSeconds: Int,
            followIdleCheckSeconds: TimeInterval,
            freshStatusTimeoutSeconds: Int = ControlContract.freshStatusAnswerSeconds
        ) {
            self.maximumConnections = maximumConnections
            self.maximumFollowers = maximumFollowers
            self.requestTimeoutSeconds = requestTimeoutSeconds
            self.freshStatusTimeoutSeconds = freshStatusTimeoutSeconds
            self.writeTimeoutSeconds = writeTimeoutSeconds
            self.followIdleCheckSeconds = followIdleCheckSeconds
        }
    }

    private let listener: ControlListener
    private let handler: any ControlRequestHandling
    private let limits: Limits
    private let state = NSCondition()
    private var connections = 0
    /// Follow requests admitted under the follower cap, answered or not.
    private var followers = 0
    /// Follows that have their answer and are registered for draining.
    private var streams = 0
    /// Handler calls that have not returned, including ones whose
    /// connection already gave up on them.
    private var outstandingHandlers = 0
    private var follows: [ObjectIdentifier: ControlFollowQueue] = [:]
    private var stopping = false
    private var started = false
    private var acceptRunning = false
    private var wakeRead: Int32 = -1
    private var wakeWrite: Int32 = -1

    public init(listener: ControlListener, handler: any ControlRequestHandling, limits: Limits = .standard) {
        self.listener = listener
        self.handler = handler
        self.limits = limits
    }

    /// Starts the accept thread. Runs once.
    public func start() throws(ControlSocketError) {
        var pipeFDs: [Int32] = [-1, -1]
        state.lock()
        defer { state.unlock() }
        guard !started, !stopping else { return }
        guard pipe(&pipeFDs) == 0 else { throw .posix(errno) }
        for fd in pipeFDs {
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        }
        wakeRead = pipeFDs[0]
        wakeWrite = pipeFDs[1]
        started = true
        acceptRunning = true
        let thread = Thread { [self] in acceptLoop() }
        thread.name = "control-accept"
        thread.start()
    }

    /// What ``stop(timeout:waitingFor:)`` waits for.
    public enum Drain: Sendable {
        /// Every connection thread.
        case connections
        /// Only follows that already have their answer, which need nothing
        /// more from the handler to finish. For app quit, where any other
        /// connection, including a follow request not yet answered, may be
        /// waiting for the main actor that is stopping the server.
        case followers
    }

    /// Stops accepting and ends every follow with a ``ControlResponse/followEnd``
    /// frame, then waits up to `timeout` seconds for the accept thread to
    /// close the endpoint and for the connections `drain` names. Returns
    /// whether they all finished. The accept thread alone closes the
    /// listener and its wake pipe, so no descriptor is closed under it.
    @discardableResult
    public func stop(timeout: TimeInterval = 10, waitingFor drain: Drain = .connections) -> Bool {
        state.lock()
        let wasStarted = started
        stopping = true
        let queues = Array(follows.values)
        if wakeWrite >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(wakeWrite, &byte, 1)
        }
        state.unlock()
        for queue in queues { queue.finish() }
        guard wasStarted else {
            listener.close()
            return true
        }
        let limit = Date(timeIntervalSinceNow: timeout)
        state.lock()
        defer { state.unlock() }
        func pending() -> Bool {
            switch drain {
            case .connections: return acceptRunning || connections > 0
            case .followers: return acceptRunning || streams > 0
            }
        }
        while pending() {
            if !state.wait(until: limit) { break }
        }
        return !pending()
    }

    /// Connections currently served, for tests.
    public var activeConnections: Int { state.withLock { connections } }

    // MARK: Accepting

    private func acceptLoop() {
        defer {
            listener.close()
            state.lock()
            Darwin.close(wakeRead)
            Darwin.close(wakeWrite)
            wakeRead = -1
            wakeWrite = -1
            acceptRunning = false
            state.broadcast()
            state.unlock()
        }
        let wake = state.withLock { wakeRead }
        while !state.withLock({ stopping }) {
            var descriptors = [
                pollfd(fd: listener.fd, events: Int16(POLLIN), revents: 0),
                pollfd(fd: wake, events: Int16(POLLIN), revents: 0),
            ]
            let ready = poll(&descriptors, 2, -1)
            if ready < 0 {
                if errno == EINTR { continue }
                return
            }
            if descriptors[1].revents != 0 { return }
            while !state.withLock({ stopping }) {
                let accepted: Int32?
                do { accepted = try listener.accept() } catch { break }
                guard let fd = accepted else { break }
                admit(fd)
            }
        }
    }

    private func admit(_ fd: Int32) {
        guard ControlListener.peerIsSameUser(fd) else {
            ControlListener.closeConnection(fd)
            return
        }
        let admitted: Bool = state.withLock {
            guard !stopping, connections < limits.maximumConnections else { return false }
            connections += 1
            return true
        }
        guard admitted else {
            // Best effort and never blocking: a busy endpoint must not hold
            // the accept thread on a peer that does not read.
            if let body = try? ControlCodec.encode(.error(ControlError(.busy))) {
                ControlFrameIO.writeOnce(body, to: fd)
            }
            ControlListener.closeConnection(fd)
            return
        }
        let thread = Thread { [self] in
            serve(fd)
            ControlListener.closeConnection(fd)
            state.lock()
            connections -= 1
            state.broadcast()
            state.unlock()
        }
        thread.name = "control-connection"
        thread.start()
    }

    // MARK: One connection

    private func serve(_ fd: Int32) {
        let request: ControlRequest
        do {
            let body = try ControlFrameIO.read(
                from: fd, maximumBytes: ControlContract.maximumRequestBytes,
                deadline: .after(seconds: limits.requestTimeoutSeconds)
            )
            request = try ControlCodec.decodeRequest(body)
        } catch let error as ControlIOError {
            switch error {
            case .tooLarge: send(.error(ControlError(.requestTooLarge)), to: fd)
            case .timedOut: send(.error(ControlError(.timedOut)), to: fd)
            case .closed, .posix: break
            }
            return
        } catch let error as ControlDecodeError {
            send(.error(ControlError(Self.code(for: error))), to: fd)
            return
        } catch {
            return
        }

        if request.isStream {
            let admitted: Bool = state.withLock {
                guard followers < limits.maximumFollowers else { return false }
                followers += 1
                return true
            }
            guard admitted else {
                send(.error(ControlError(.busy)), to: fd)
                return
            }
        }
        defer {
            if request.isStream { state.withLock { followers -= 1 } }
        }

        guard let answer = awaitAnswer(request) else {
            send(.error(ControlError(.timedOut)), to: fd)
            return
        }
        defer { answer.unsubscribe?() }
        guard request.isStream, let queue = answer.follow else {
            for frame in answer.frames {
                guard send(frame, to: fd) else { return }
            }
            return
        }
        // Registered before the initial frames go out: once the tool can
        // read its snapshot, a stop already knows to end this follow.
        let key = ObjectIdentifier(queue)
        let registered: Bool = state.withLock {
            guard !stopping else { return false }
            follows[key] = queue
            streams += 1
            return true
        }
        defer {
            if registered {
                state.lock()
                follows[key] = nil
                streams -= 1
                state.broadcast()
                state.unlock()
            }
        }
        for frame in answer.frames {
            guard send(frame, to: fd) else { return }
        }
        guard registered else {
            send(.followEnd, to: fd)
            return
        }
        stream(queue, to: fd)
    }

    private func stream(_ queue: ControlFollowQueue, to fd: Int32) {
        while true {
            switch queue.next(timeout: limits.followIdleCheckSeconds) {
            case .event(let event):
                guard send(.logEvent(event), to: fd) else { return }
            case .frame(let frame):
                guard send(frame, to: fd) else { return }
            case .finished:
                send(.followEnd, to: fd)
                return
            case .timedOut:
                if peerHungUp(fd) { return }
            }
        }
    }

    /// A follower sends nothing after its request, so any readable state
    /// means it closed (or broke protocol); either way the follow ends.
    private func peerHungUp(_ fd: Int32) -> Bool {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = poll(&descriptor, 1, 0)
        return ready != 0
    }

    @discardableResult
    private func send(_ response: ControlResponse, to fd: Int32) -> Bool {
        guard let body = try? ControlCodec.encode(response) else { return false }
        do {
            try ControlFrameIO.write(body, to: fd, deadline: .after(seconds: limits.writeTimeoutSeconds))
            return true
        } catch {
            return false
        }
    }

    /// Bridges the async handler onto this dedicated connection thread. The
    /// thread is not part of the cooperative pool, so blocking it is safe,
    /// and the wait is bounded by the request deadline: a stalled handler
    /// costs its connection a timeout, not its slot forever. An answer that
    /// arrives after the wait gave up is released, never served.
    private func awaitAnswer(_ request: ControlRequest) -> ControlAnswer? {
        // A permit per handler call, held until the call returns, so a
        // stalled handler cannot accumulate calls behind connections that
        // already timed out.
        let permitted: Bool = state.withLock {
            guard outstandingHandlers < limits.maximumConnections else { return false }
            outstandingHandlers += 1
            return true
        }
        guard permitted else { return .refusal(ControlError(.busy)) }
        let slot = AnswerSlot()
        let done = DispatchSemaphore(value: 0)
        let handler = handler
        Task { [self] in
            let answer = await handler.answer(request, stillWanted: { !slot.isAbandoned })
            if !slot.deliver(answer) {
                answer.follow?.finish()
                answer.unsubscribe?()
            }
            state.withLock { outstandingHandlers -= 1 }
            done.signal()
        }
        let seconds = request.operation == .status && request.refresh
            ? limits.freshStatusTimeoutSeconds : limits.requestTimeoutSeconds
        let waited = done.wait(timeout: .now() + .seconds(seconds))
        if waited == .success { return slot.take() }
        return slot.abandon()
    }

    /// Handler calls that have not returned, for tests.
    public var pendingHandlerCalls: Int { state.withLock { outstandingHandlers } }

    static func code(for error: ControlDecodeError) -> ControlErrorCode {
        switch error {
        case .malformed: return .malformedRequest
        case .unsupportedVersion: return .unsupportedVersion
        case .unknownOperation: return .unknownOperation
        case .tooLarge: return .requestTooLarge
        }
    }
}

/// Hands one answer from the handler task to the connection thread. Either
/// the answer is delivered before the thread gives up, or the thread gives
/// up first and the late answer is reported as undelivered.
private final class AnswerSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var value: ControlAnswer?
    private var abandoned = false

    /// False when the connection already gave up on the answer.
    func deliver(_ answer: ControlAnswer) -> Bool {
        lock.withLock {
            guard !abandoned else { return false }
            value = answer
            return true
        }
    }

    func take() -> ControlAnswer? { lock.withLock { value } }

    var isAbandoned: Bool { lock.withLock { abandoned } }

    /// Gives up, unless the answer arrived in the meantime.
    func abandon() -> ControlAnswer? {
        lock.withLock {
            abandoned = true
            return value
        }
    }
}
