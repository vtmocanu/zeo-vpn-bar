import COpenConnect
import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

/// The watcher owns incoming frames after the initial command. Cancellation
/// writes the command pipe and shuts down an owned TCP duplicate; a stop of a
/// standing tunnel does the second only after `goodbyeLimit`. Replacement and
/// detachment share the watcher lock; each candidate detaches before freeing
/// vpninfo. The watcher joins before the auth or tunnel session returns.
final class AuthControl: @unchecked Sendable {
    // A5: allow another candidate within the app's 60-second auth phase.
    // This kernel option bounds TCP establishment, not an established TLS
    // handshake, certificate reads or resolver work (the A3 residuals).
    static let tcpConnectTimeoutSeconds: Int32 = 15
    let descriptor: Int32
    let secrets: RunnerSecretHandoff?
    private let trace: @Sendable (String) -> Void
    private let condition = NSCondition()
    private let watcher = DispatchGroup()
    private var finished = false
    private var cancelled = false
    /// Its own lock, so that the watchdog can ask without `condition`, which a
    /// rescue holds while it asks the watchdog.
    private let violationLock = NSLock()
    private var violationValue = false
    private var violation: Bool {
        get { violationLock.withLock { violationValue } }
        set { violationLock.withLock { violationValue = newValue } }
    }
    var hasViolation: Bool { violation }
    /// One frame at a time: its length and its body are two writes.
    let tunnelFrames = NSLock()
    private var expectedPrompt: ChallengePromptID?
    private var responseReady = false
    private var commandPipe: Int32 = -1
    private var interruptSocket: Int32 = -1
    enum Pause: Equatable {
        /// A reconnect that stalled is tried anew.
        case stalled
        /// The helper's command, which its deadline names.
        case requested(deadline: UInt64)
    }
    /// Written, and not yet taken by the loop.
    private var pauseWritten: Pause?
    /// Connected, and no repair of the connection has begun.
    private var isStanding = false
    /// How long the library may take to end a standing session on the gateway
    /// after a stop. Well below the helper's own limit for the runner's end.
    static let goodbyeLimit = DispatchTimeInterval.seconds(2)
    private let goodbyeLimit: DispatchTimeInterval
    /// AnyConnect opens a TCP connection after the first only to repair it, and
    /// says goodbye on the one it has. GlobalProtect signs out on a new one.
    private let newConnectionIsRepair: Bool
    private enum Goodbye { case none, underway, over }
    private var goodbye = Goodbye.none
    private var wakeReader: Int32 = -1
    private var wakeWriter: Int32 = -1
    // Charged only on the library thread; excess diagnostics never reach I/O.
    private var diagnosticBudget: RunnerStreamBudget

    init(
        descriptor: Int32, secrets: RunnerSecretHandoff? = nil,
        goodbyeLimit: DispatchTimeInterval = AuthControl.goodbyeLimit, newConnectionIsRepair: Bool = true,
        trace: @escaping @Sendable (String) -> Void = { _ in },
        diagnosticClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }
    ) throws {
        self.descriptor = descriptor
        self.secrets = secrets
        self.goodbyeLimit = goodbyeLimit
        self.newConnectionIsRepair = newConnectionIsRepair
        self.trace = trace
        diagnosticBudget = RunnerStreamBudget(
            framesPerSecond: EngineRunnerProtocolContract.diagnosticFramesPerSecond,
            burst: EngineRunnerProtocolContract.diagnosticBurst, now: diagnosticClock
        )
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        guard setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw RunnerProtocolError.ioFailure(errno: errno)
        }
        // Idle input waits in poll indefinitely. Only a started, incomplete
        // frame has this deadline, matching the peer's checked write timeout.
        guard setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw RunnerProtocolError.ioFailure(errno: errno)
        }
        var wake: [Int32] = [-1, -1]
        guard pipe(&wake) == 0 else { throw RunnerProtocolError.ioFailure(errno: errno) }
        for end in wake {
            let flags = fcntl(end, F_GETFL)
            guard flags >= 0, fcntl(end, F_SETFL, flags | O_NONBLOCK) == 0,
                  fcntl(end, F_SETFD, FD_CLOEXEC) == 0 else {
                let code = errno
                close(wake[0]); close(wake[1])
                throw RunnerProtocolError.ioFailure(errno: code)
            }
        }
        wakeReader = wake[0]; wakeWriter = wake[1]
    }

    var isCancelled: Bool {
        condition.lock()
        defer { condition.unlock() }
        return cancelled
    }

    var protocolViolated: Bool {
        condition.lock()
        defer { condition.unlock() }
        return violation
    }

    func start(budget initialBudget: RunnerStreamBudget) {
        watcher.enter()
        Thread {
            defer { self.watcher.leave() }
            self.trace("watcher.enter")
            var budget = initialBudget
            do {
                while true {
                    self.condition.lock()
                    let done = self.finished
                    self.condition.unlock()
                    if done { return }
                    var ready = [
                        pollfd(fd: self.descriptor, events: Int16(POLLIN), revents: 0),
                        pollfd(fd: self.wakeReader, events: Int16(POLLIN), revents: 0),
                    ]
                    let polled = poll(&ready, nfds_t(ready.count), -1)
                    if polled < 0 {
                        if errno == EINTR { continue }
                        throw RunnerProtocolError.ioFailure(errno: errno)
                    }
                    self.condition.lock()
                    let ending = self.finished
                    self.condition.unlock()
                    if ending { return }
                    if ready[1].revents != 0 { continue }
                    guard ready[0].revents & Int16(POLLIN | POLLHUP | POLLERR) != 0 else {
                        if ready[0].revents & Int16(POLLNVAL) != 0 { throw RunnerProtocolError.ioFailure(errno: EBADF) }
                        continue
                    }
                    let stream: RunnerStream = self.secrets == nil ? .helperToTunnel : .appToAuth
                    self.trace("watcher.readFrame.enter")
                    let frame = try RunnerFrameIO.readFrame(from: self.descriptor, stream: stream, budget: &budget)
                    if self.secrets == nil {
                        var decoded: TunnelRunnerCommand?
                        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeTunnelCommand($0) }
                        guard let command = decoded.take() else { throw RunnerProtocolError.invalidBody }
                        switch consume command {
                        case .stop: self.stop()
                        case .tunnelStart: self.endInput(protocolViolation: true)
                        case .openVPNStart: self.endInput(protocolViolation: true)
                        case .reconnect(let deadline):
                            self.pauseStanding(until: deadline)
                            continue
                        }
                        return
                    }
                    var decoded: AuthRunnerRequest?
                    try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthRequest($0) }
                    guard let request = decoded.take() else { throw RunnerProtocolError.invalidBody }
                    self.trace("watcher.frameRead")
                    switch consume request {
                    case .cancel:
                        self.trace("watcher.cancelReceived")
                        self.endInput(protocolViolation: false)
                        return
                    case .formResponse(let response):
                        self.condition.lock()
                        guard !self.finished, !self.cancelled, !self.responseReady,
                              self.expectedPrompt == response.promptID
                        else {
                            self.condition.unlock()
                            self.endInput(protocolViolation: true)
                            return
                        }
                        self.secrets?.put(response)
                        self.trace("watcher.responseReady")
                        self.responseReady = true
                        self.condition.broadcast()
                        self.condition.unlock()
                    case .authStart:
                        self.endInput(protocolViolation: true)
                        return
                    case .serverKeyLook:
                        self.endInput(protocolViolation: true)
                        return
                    }
                }
            } catch RunnerProtocolError.endOfStream {
                self.endInput(protocolViolation: false)
            } catch {
                self.endInput(protocolViolation: true)
            }
        }.start()
    }

    /// The helper's stop. A connection that stands is left open: the library
    /// takes the cancel, ends its loop, which carries no packet from then on,
    /// and tells the gateway that the session is over. AnyConnect does so on
    /// the connection it has, GlobalProtect on a new one. After the limit, and
    /// at once when nothing stands, the end is forced.
    private func stop() {
        condition.lock()
        let begins = !finished && !cancelled && !violation && isStanding && pauseWritten == nil && commandPipe >= 0
            && copenconnect_cancel(commandPipe) == 0
        if begins {
            cancelled = true
            goodbye = .underway
            trace("goodbye.begin")
            condition.broadcast()
        }
        condition.unlock()
        guard begins else { return endInput(protocolViolation: false) }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + goodbyeLimit) { [weak self] in
            self?.endInput(protocolViolation: false)
        }
    }

    /// What the library finds while it says goodbye is not why the session
    /// ended.
    var hasBegunGoodbye: Bool {
        condition.lock(); defer { condition.unlock() }
        return goodbye != .none
    }

    /// The library says that GlobalProtect's connection is broken and that it
    /// makes a new one. A stop that comes later finds nothing standing, and
    /// one that came first does not wait for a goodbye. For AnyConnect the
    /// same message can mean its UDP session; there the new connection tells.
    func repairBegins() {
        condition.lock()
        defer { condition.unlock() }
        guard !newConnectionIsRepair else { return }
        isStanding = false
        if goodbye == .underway { forceEnd(protocolViolation: false) }
    }

    private func endInput(protocolViolation: Bool) {
        condition.lock()
        defer { condition.unlock() }
        forceEnd(protocolViolation: protocolViolation)
    }

    /// With the lock held.
    private func forceEnd(protocolViolation: Bool) {
        guard !finished else { return }
        cancelled = true
        if goodbye == .underway { goodbye = .over }
        trace("watcher.endInput")
        violation = violation || protocolViolation
        condition.broadcast()
        // The library creates a nonblocking pipe. EAGAIN means a command is
        // already pending. The candidate cannot detach/free the pipe while
        // this lock is held; between candidates no command pipe is attached.
        if commandPipe >= 0 {
            let result = copenconnect_cancel(commandPipe)
            trace("watcher.cancelWrite=\(result)")
            if result != 0 { violation = true }
        } else { trace("watcher.noPipe") }
        if interruptSocket >= 0 {
            let result = shutdown(interruptSocket, SHUT_RDWR)
            trace("watcher.socketShutdown=\(result)")
        }
    }

    func send(_ event: borrowing AuthRunnerEvent) throws {
        let body = try RunnerFrameCodec.encode(event)
        try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .authToApp)
    }

    func send(_ event: TunnelRunnerEvent) throws {
        let body = try RunnerFrameCodec.encode(event)
        try tunnelFrames.withLock { try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .tunnelToHelper) }
    }

    /// Tries to send the last frame of a session that did not end by itself:
    /// not beside a frame that is being written, and without waiting for a
    /// helper that does not read. A part of a frame counts as none there. The
    /// reason is asked for right before the write. The process ends after it. The
    /// thread that reads commands shares the socket and then sees no data
    /// instead of waiting; that is harmless, because the session can no longer
    /// get past the watchdog's `finish`.
    func sendLast(_ claimReason: () -> TunnelExitCode?) {
        guard tunnelFrames.try() else { return trace("lastFrame.busy") }
        defer { tunnelFrames.unlock() }
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0,
              let reason = claimReason(), let body = try? RunnerFrameCodec.encode(TunnelRunnerEvent.exited(reason)) else { return }
        do { try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .tunnelToHelper) } catch { trace("lastFrame.failed") }
    }

    /// Lets the running loop return, to be run again once. `stillDue` is asked
    /// right before the write. Nothing after a cancel.
    func pause(_ kind: Pause = .stalled, if stillDue: () -> Bool) {
        condition.lock(); defer { condition.unlock() }
        guard !finished, !cancelled, commandPipe >= 0, stillDue() else { return }
        // The limit and the helper can both ask. A second byte would stop the
        // next loop, which nothing allows to run again.
        if pauseWritten != nil { return trace("pausePending") }
        let result = copenconnect_pause(commandPipe)
        pauseWritten = result == 0 ? kind : nil
        trace("pauseWrite=\(result)")
    }

    /// The helper's request. A repair that is under way is left alone: a pause
    /// would break it and begin another one. After the deadline the silence
    /// it was made for may be over.
    func pauseStanding(until deadline: UInt64) {
        pause(.requested(deadline: deadline), if: {
            if !isStanding { trace("pauseNotStanding") }
            let isInTime = RunnerClock.nanoseconds < deadline
            if !isInTime { trace("pauseTooLate") }
            return isStanding && isInTime
        })
    }

    /// The library's thread tells when the connection is made, when a repair
    /// begins, and when it is done.
    func setStanding(_ standing: Bool) {
        condition.lock(); defer { condition.unlock() }
        isStanding = standing
    }

    /// Whether the loop may run again: one written pause allows it once, and
    /// a cancel or a protocol violation never does.
    func takePause() -> Pause? {
        condition.lock(); defer { condition.unlock() }
        guard !finished, !cancelled, !violation, let pause = pauseWritten else { return nil }
        pauseWritten = nil
        // The library has closed its connection for it: a stop from now on
        // finds nothing to say goodbye to.
        isStanding = false
        return pause
    }

    func abortProtocol() { endInput(protocolViolation: true) }
    func interrupt() { endInput(protocolViolation: false) }
    func recordTrace(_ label: String) { trace(label) }

    func diagnostic(_ code: Int32) {
        // These constants are generated from a class, never from the library's
        // formatted buffer or its arguments. All values, even binary identity
        // data and newly obtained cookies, are absent by construction.
        let text: String
        switch code {
        case Int32(COPENCONNECT_CONNECT_FAILED.rawValue): text = "connection failed"
        case Int32(COPENCONNECT_TLS_FAILED.rawValue): text = "TLS transport failed"
        case Int32(COPENCONNECT_SAML_REQUIRED.rawValue): text = "SAML sign-in required"
        case Int32(COPENCONNECT_RECONNECTING.rawValue): text = "reconnecting"
        case Int32(COPENCONNECT_IP_CHANGED.rawValue): text = "tunnel address changed"
        case Int32(COPENCONNECT_SESSION_REJECTED.rawValue): text = "session rejected"
        default: return
        }
        if isCancelled { return }
        do { try diagnosticBudget.charge() } catch { return }
        guard let line = EngineDiagnosticLine(rawValue: text) else { return }
        do {
            if secrets == nil { try send(TunnelRunnerEvent.diagnostic(line)) }
            else { try send(AuthRunnerEvent.diagnostic(line)) }
        } catch {
            trace("diagnostic.writeFailed")
            abortProtocol()
        }
    }

    func prompt(_ form: GatewayAuthForm) throws -> ChallengeResponse? {
        condition.lock()
        if cancelled { condition.unlock(); return nil }
        expectedPrompt = form.promptID
        responseReady = false
        condition.unlock()
        let event = AuthRunnerEvent.form(form)
        trace("prompt.send")
        try send(event)
        condition.lock()
        defer { condition.unlock() }
        trace("prompt.wait")
        while !cancelled && !responseReady { condition.wait() }
        expectedPrompt = nil
        responseReady = false
        if cancelled { trace("prompt.cancelled"); _ = secrets?.takeResponse(); return nil }
        trace("prompt.responseTaken")
        return secrets?.takeResponse()
    }

    func attachCommandPipe(_ descriptor: Int32) {
        condition.lock()
        defer { condition.unlock() }
        commandPipe = descriptor
        trace("pipe.attached")
        if cancelled && copenconnect_cancel(commandPipe) != 0 { violation = true }
    }

    func detachCommandPipe() {
        condition.lock()
        commandPipe = -1
        if interruptSocket >= 0 { close(interruptSocket); interruptSocket = -1 }
        trace("pipe.detached")
        condition.unlock()
    }

    /// GnuTLS can poll its transport inside gnutls_handshake without including
    /// the command pipe. A duplicate gives the watcher a stable socket identity
    /// to interrupt, even if the library closes/reuses its descriptor number.
    /// One TCP duplicate per candidate; replacement and shutdown share a lock.
    func captureInterruptSocket(
        _ descriptor: Int32,
        setConnectTimeout: (Int32, UnsafePointer<Int32>) -> Int32 = { descriptor, timeout in
            setsockopt(descriptor, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, timeout, socklen_t(MemoryLayout<Int32>.size))
        }
    ) {
        condition.lock()
        defer { condition.unlock() }
        var kind: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &kind, &length) == 0, kind == SOCK_STREAM else { return }
        var timeout = Self.tcpConnectTimeoutSeconds
        guard setConnectTimeout(descriptor, &timeout) == 0 else {
            trace("socket.connectTimeoutFailed=\(errno)")
            violation = true
            cancelled = true
            condition.broadcast()
            if commandPipe >= 0 { _ = copenconnect_cancel(commandPipe) }
            return
        }
        var noSignal: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            trace("socket.noSignalFailed=\(errno)")
            violation = true
            cancelled = true
            condition.broadcast()
            if commandPipe >= 0 { _ = copenconnect_cancel(commandPipe) }
            return
        }
        let owned = fcntl(descriptor, F_DUPFD_CLOEXEC, 6)
        guard owned >= 0 else {
            trace("socket.duplicateFailed=\(errno)")
            violation = true
            cancelled = true
            condition.broadcast()
            if commandPipe >= 0 { _ = copenconnect_cancel(commandPipe) }
            return
        }
        if interruptSocket >= 0 { close(interruptSocket) }
        interruptSocket = owned
        trace("socket.captured")
        if newConnectionIsRepair {
            isStanding = false
            if goodbye == .underway { goodbye = .over }
        }
        // The connection that GlobalProtect says goodbye on may be made.
        if cancelled, goodbye != .underway {
            _ = shutdown(interruptSocket, SHUT_RDWR)
            // Before connect, shutdown may return ENOTCONN. Re-arm the pipe
            // so cancellable_connect observes cancel before starting TLS.
            if commandPipe >= 0 { _ = copenconnect_cancel(commandPipe) }
            trace("socket.capturedAfterCancel")
        }
    }

    func finish() {
        condition.lock()
        finished = true
        condition.broadcast()
        let wakeResult = wakeWriter >= 0 ? copenconnect_cancel(wakeWriter) : 0
        trace("finish.wakeWrite=\(wakeResult)")
        condition.unlock()
        // Unblocks even a partial input frame. Writing the terminal event is
        // still possible; the read side is no longer needed for this attempt.
        let readShutdown = shutdown(descriptor, SHUT_RD)
        trace("finish.shutdownRead=\(readShutdown)")
        trace("finish.join")
        watcher.wait()
        trace("finish.joined")
        condition.lock()
        if interruptSocket >= 0 { close(interruptSocket); interruptSocket = -1 }
        if wakeReader >= 0 { close(wakeReader); wakeReader = -1 }
        if wakeWriter >= 0 { close(wakeWriter); wakeWriter = -1 }
        condition.unlock()
        _ = secrets?.takeResponse()
    }

    deinit {
        // Controls used without starting a watcher (including setup failures)
        // still own the wake descriptors. Started watchers retain the control.
        if wakeReader >= 0 { close(wakeReader) }
        if wakeWriter >= 0 { close(wakeWriter) }
    }
}
