import COpenConnect
import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

/// The watcher owns incoming frames after the initial command. Cancellation
/// writes the command pipe and shuts down an owned TCP duplicate. Replacement and
/// detachment share the watcher lock; each candidate detaches before freeing
/// vpninfo. The watcher joins before the auth or tunnel session returns.
final class AuthControl: @unchecked Sendable {
    let descriptor: Int32
    let secrets: RunnerSecretHandoff?
    private let trace: @Sendable (String) -> Void
    private let condition = NSCondition()
    private let watcher = DispatchGroup()
    private var finished = false
    private var cancelled = false
    private var violation = false
    private var expectedPrompt: ChallengePromptID?
    private var responseReady = false
    private var commandPipe: Int32 = -1
    private var interruptSocket: Int32 = -1

    init(descriptor: Int32, secrets: RunnerSecretHandoff? = nil, trace: @escaping @Sendable (String) -> Void = { _ in }) throws {
        self.descriptor = descriptor
        self.secrets = secrets
        self.trace = trace
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        guard setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0 else {
            throw RunnerProtocolError.ioFailure(errno: errno)
        }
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
            var budget = initialBudget
            do {
                while true {
                    let stream: RunnerStream = self.secrets == nil ? .helperToTunnel : .appToAuth
                    let frame = try RunnerFrameIO.readFrame(from: self.descriptor, stream: stream, budget: &budget)
                    if self.secrets == nil {
                        var decoded: TunnelRunnerCommand?
                        try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeTunnelCommand($0) }
                        guard let command = decoded.take() else { throw RunnerProtocolError.invalidBody }
                        switch consume command {
                        case .stop: self.endInput(protocolViolation: false)
                        case .tunnelStart: self.endInput(protocolViolation: true)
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
                    }
                }
            } catch RunnerProtocolError.endOfStream {
                self.endInput(protocolViolation: false)
            } catch {
                self.endInput(protocolViolation: true)
            }
        }.start()
    }

    private func endInput(protocolViolation: Bool) {
        condition.lock()
        defer { condition.unlock() }
        guard !finished else { return }
        cancelled = true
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
        try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .tunnelToHelper)
    }

    func abortProtocol() { endInput(protocolViolation: true) }
    func interrupt() { endInput(protocolViolation: false) }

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
    func captureInterruptSocket(_ descriptor: Int32) {
        condition.lock()
        defer { condition.unlock() }
        var kind: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &kind, &length) == 0, kind == SOCK_STREAM else { return }
        var noSignal: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            violation = true
            cancelled = true
            condition.broadcast()
            if commandPipe >= 0 { _ = copenconnect_cancel(commandPipe) }
            return
        }
        let owned = fcntl(descriptor, F_DUPFD_CLOEXEC, 6)
        guard owned >= 0 else {
            violation = true
            cancelled = true
            condition.broadcast()
            if commandPipe >= 0 { _ = copenconnect_cancel(commandPipe) }
            return
        }
        if interruptSocket >= 0 { close(interruptSocket) }
        interruptSocket = owned
        trace("socket.captured")
        if cancelled {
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
        condition.unlock()
        // Unblocks even a partial input frame. Writing the terminal event is
        // still possible; the read side is no longer needed for this attempt.
        _ = shutdown(descriptor, SHUT_RD)
        trace("finish.join")
        watcher.wait()
        trace("finish.joined")
        condition.lock()
        if interruptSocket >= 0 { close(interruptSocket); interruptSocket = -1 }
        condition.unlock()
        _ = secrets?.takeResponse()
    }
}
