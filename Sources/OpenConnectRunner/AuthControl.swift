import COpenConnect
import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

/// The watcher owns incoming frames after authStart. It never calls the
/// library: cancellation is a byte on its command pipe. The owner joins the
/// watcher before freeing vpninfo and its pipe, preventing descriptor reuse.
final class AuthControl: @unchecked Sendable {
    let descriptor: Int32
    let secrets: RunnerSecretHandoff
    private let condition = NSCondition()
    private let watcher = DispatchGroup()
    private var finished = false
    private var cancelled = false
    private var violation = false
    private var expectedPrompt: ChallengePromptID?
    private var responseReady = false
    private var commandPipe: Int32 = -1

    init(descriptor: Int32, secrets: RunnerSecretHandoff) throws {
        self.descriptor = descriptor
        self.secrets = secrets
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

    func start(commandPipe: Int32, budget initialBudget: RunnerStreamBudget) {
        self.commandPipe = commandPipe
        watcher.enter()
        Thread {
            defer { self.watcher.leave() }
            var budget = initialBudget
            do {
                while true {
                    let frame = try RunnerFrameIO.readFrame(from: self.descriptor, stream: .appToAuth, budget: &budget)
                    var decoded: AuthRunnerRequest?
                    try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthRequest($0) }
                    guard let request = decoded.take() else { throw RunnerProtocolError.invalidBody }
                    switch consume request {
                    case .cancel:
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
                        self.secrets.put(response)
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
        violation = violation || protocolViolation
        condition.broadcast()
        // The library creates a nonblocking pipe. EAGAIN means a command is
        // already pending; both ends remain live until this watcher joins.
        if copenconnect_cancel(commandPipe) != 0 { violation = true }
    }

    func send(_ event: borrowing AuthRunnerEvent) throws {
        let body = try RunnerFrameCodec.encode(event)
        try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .authToApp)
    }

    func prompt(_ form: GatewayAuthForm) throws -> ChallengeResponse? {
        condition.lock()
        if cancelled { condition.unlock(); return nil }
        expectedPrompt = form.promptID
        responseReady = false
        condition.unlock()
        let event = AuthRunnerEvent.form(form)
        try send(event)
        condition.lock()
        defer { condition.unlock() }
        while !cancelled && !responseReady { condition.wait() }
        expectedPrompt = nil
        responseReady = false
        return secrets.takeResponse()
    }

    func finish() {
        condition.lock()
        finished = true
        condition.broadcast()
        condition.unlock()
        // Unblocks even a partial input frame. Writing the terminal event is
        // still possible; the read side is no longer needed for this attempt.
        _ = shutdown(descriptor, SHUT_RD)
        watcher.wait()
        _ = secrets.takeResponse()
    }
}
