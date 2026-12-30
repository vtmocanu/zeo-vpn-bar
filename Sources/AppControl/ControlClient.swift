import Darwin
import Foundation

/// Why the tool got no usable answer.
public enum ControlClientError: Error, Equatable, Sendable {
    /// No app is serving the endpoint.
    case appNotRunning
    /// The endpoint is not private to this user, or the listener is another
    /// user; it was not used.
    case untrustedEndpoint
    /// The app is serving as many connections as it allows.
    case busy
    /// The app did not answer in time.
    case timedOut
    /// The app answered with a frame this tool cannot use, or the exchange
    /// ended early.
    case protocolFailure
    /// The app speaks another protocol version.
    case versionMismatch
    /// The app refused the request.
    case refused(ControlError)
    /// The app stopped (quit) before the action reached a final state; the
    /// attempt's outcome is unknown to the tool.
    case appStoppedFirst
    /// quit: the app closed the connection without accepting the request,
    /// and its process had not exited when the time ran out. It may still
    /// quit.
    case quitUnconfirmed
    /// quitGuarded: the app refused the quit and keeps running.
    case quitRefused(ControlQuitRefusal)
    /// A system call failed with this errno.
    case posix(Int32)
}

/// One exchange with the running app. The tool makes one connection per
/// command.
public protocol ControlTransport: Sendable {
    func status() throws(ControlClientError) -> ControlStatus
    /// `status --refresh`: the app reads the helper afresh, then answers.
    /// An app that answered without that read (one built before the flag)
    /// is a version mismatch.
    func freshStatus() throws(ControlClientError) -> ControlStatus
    func logs(profile: String?) throws(ControlClientError) -> ControlLogs
    /// Prints the retained lines through `initial`, then each event through
    /// `event` until the app ends the stream or the connection fails.
    func followLogs(
        profile: String?,
        initial: (ControlLogs) -> Void,
        event: (ControlLogEvent) -> Void
    ) throws(ControlClientError)
    /// Starts a connect or disconnect and reports each state through
    /// `progress`, the first being the state when the action was taken,
    /// until the final result. Ctrl-C only stops the waiting.
    func action(
        _ operation: ControlRequest.Operation,
        profile: String,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult
    /// Creates one profile, as the editor's Save does. A refusal arrives as
    /// ``ControlClientError/refused(_:)``.
    func createProfile(_ spec: ControlProfileSpec) throws(ControlClientError) -> ControlProfileCreated
    /// Gives one profile, by exact ID or unique name, another name.
    func renameProfile(_ selector: String, to newName: String) throws(ControlClientError) -> ControlProfileRenamed
    /// One profile's settings that are not secret, by exact ID or unique name.
    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings
    /// Runs a helper operation and reports each helper status through
    /// `progress`, the first being the status when it was taken, until the
    /// result. `progress` returns false to stop waiting, and the call then
    /// returns nil; the operation itself goes on in the app. `deadline`, when
    /// given, bounds the whole exchange, including the wait for the first
    /// frame; past it the call throws ``ControlClientError/timedOut``.
    /// Ctrl-C only stops the waiting.
    func helper(
        _ operation: ControlRequest.Operation,
        deadline: ControlDeadline?,
        progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult?
    /// Asks the app to quit as its menu's Quit does, then waits until the
    /// process that served the request has exited, so its endpoint is gone.
    /// `deadline` bounds the whole exchange; past it the call throws
    /// ``ControlClientError/timedOut``. Ctrl-C only stops the waiting.
    func quit(deadline: ControlDeadline) throws(ControlClientError)
    /// `connect` that names its attempt: `accepted` gets the token of the
    /// attempt the connect asked for, before any state. The token only names
    /// that attempt; a state carrying it, or a `reached` result, shows that
    /// it started. An app built before the operation is a version mismatch.
    func trackedConnect(
        profile: String,
        accepted: (String) -> Void,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult
    /// Disconnects only the named attempt; a result of `staleAttempt` means
    /// it was not the profile's current attempt and nothing changed.
    func disconnectAttempt(
        profile: String,
        attempt: String,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult
    /// `quit` only while exactly the named attempt is active and waiting for
    /// a gateway challenge, and nothing else is; a refusal throws
    /// ``ControlClientError/quitRefused(_:)``. Only the app's explicit
    /// acceptance counts: a connection closed without an answer throws
    /// ``ControlClientError/quitUnconfirmed`` at once, even if the app then
    /// exits. Otherwise as ``quit(deadline:)``.
    func guardedQuit(attempt: String, deadline: ControlDeadline) throws(ControlClientError)
}

/// Transports that predate the tracked operations or the rename answer as an
/// app that does not know them.
extension ControlTransport {
    public func renameProfile(_ selector: String, to newName: String) throws(ControlClientError) -> ControlProfileRenamed {
        throw .versionMismatch
    }

    public func trackedConnect(
        profile: String,
        accepted: (String) -> Void,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        throw .versionMismatch
    }

    public func disconnectAttempt(
        profile: String,
        attempt: String,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        throw .versionMismatch
    }

    public func guardedQuit(attempt: String, deadline: ControlDeadline) throws(ControlClientError) {
        throw .versionMismatch
    }
}

/// Waits for a process to exit.
public protocol ControlProcessExitWatching: Sendable {
    /// Starts watching `pid`. Called before the quit request is sent, while
    /// the process still serves the connection, so the watch cannot attach to
    /// a later process that reuses the ID.
    func watch(_ pid: pid_t) throws(ControlClientError) -> any ControlProcessExitWatch
}

public protocol ControlProcessExitWatch {
    /// Returns once the process has exited; throws ``ControlClientError/timedOut``
    /// at `deadline`.
    func wait(until deadline: ControlDeadline) throws(ControlClientError)
}

/// The production watcher: a kqueue process-exit event.
public struct KqueueProcessExitWatcher: ControlProcessExitWatching {
    public init() {}

    public func watch(_ pid: pid_t) throws(ControlClientError) -> any ControlProcessExitWatch {
        try KqueueProcessExit(pid: pid)
    }
}

final class KqueueProcessExit: ControlProcessExitWatch {
    private let queue: Int32
    /// The process had already exited when the watch was added.
    private let alreadyExited: Bool

    init(pid: pid_t) throws(ControlClientError) {
        let queue = kqueue()
        guard queue >= 0 else { throw .posix(errno) }
        _ = fcntl(queue, F_SETFD, FD_CLOEXEC)
        var change = kevent(
            ident: UInt(pid), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_ONESHOT),
            fflags: UInt32(NOTE_EXIT), data: 0, udata: nil
        )
        if kevent(queue, &change, 1, nil, 0, nil) != 0 {
            let code = errno
            guard code == ESRCH else {
                close(queue)
                throw .posix(code)
            }
            alreadyExited = true
        } else {
            alreadyExited = false
        }
        self.queue = queue
    }

    deinit { close(queue) }

    func wait(until deadline: ControlDeadline) throws(ControlClientError) {
        if alreadyExited { return }
        while true {
            let milliseconds = deadline.pollTimeout
            var event = kevent()
            var timeout = timespec(tv_sec: Int(milliseconds) / 1_000, tv_nsec: Int(milliseconds) % 1_000 * 1_000_000)
            let count = milliseconds < 0
                ? kevent(queue, nil, 0, &event, 1, nil)
                : kevent(queue, nil, 0, &event, 1, &timeout)
            if count > 0 { return }
            if count == 0 { throw .timedOut }
            if errno != EINTR { throw .posix(errno) }
        }
    }
}

/// The production transport over the Unix socket.
public struct ControlSocketClient: ControlTransport {
    public let location: ControlEndpointLocation
    public let answerTimeoutSeconds: Int
    let exitWatcher: any ControlProcessExitWatching

    public init(
        location: ControlEndpointLocation, answerTimeoutSeconds: Int = 10,
        exitWatcher: any ControlProcessExitWatching = KqueueProcessExitWatcher()
    ) {
        self.location = location
        self.answerTimeoutSeconds = answerTimeoutSeconds
        self.exitWatcher = exitWatcher
    }

    public func status() throws(ControlClientError) -> ControlStatus {
        try status(ControlRequest(operation: .status), seconds: answerTimeoutSeconds)
    }

    public func freshStatus() throws(ControlClientError) -> ControlStatus {
        // The app answers `timedOut` once its read passes
        // ``ControlContract/freshStatusAnswerSeconds``; this deadline is later,
        // so that answer, not a client timeout, ends the call.
        let answer = try status(ControlRequest(operation: .status, refresh: true), seconds: Self.freshStatusSeconds(answerTimeoutSeconds))
        guard answer.app.helperFresh == true else { throw .versionMismatch }
        return answer
    }

    /// The tool's deadline for `status --refresh`.
    public static func freshStatusSeconds(_ answerTimeoutSeconds: Int) -> Int {
        max(answerTimeoutSeconds, ControlContract.freshStatusAnswerSeconds + 10)
    }

    private func status(_ request: ControlRequest, seconds: Int) throws(ControlClientError) -> ControlStatus {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: seconds)
        try send(request, to: connection, deadline: deadline)
        guard case .statusBegin(let app, let count) = try receive(from: connection, deadline: deadline) else {
            throw .protocolFailure
        }
        var profiles: [ControlProfileStatus] = []
        for _ in 0..<count {
            guard case .profileStatus(let profile) = try receive(from: connection, deadline: deadline) else {
                throw .protocolFailure
            }
            profiles.append(profile)
        }
        guard case .end(let ended) = try receive(from: connection, deadline: deadline), ended == count else {
            throw .protocolFailure
        }
        return ControlStatus(app: app, profiles: profiles)
    }

    public func logs(profile: String?) throws(ControlClientError) -> ControlLogs {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: .logs, profile: profile), to: connection, deadline: deadline)
        return try receiveLogs(from: connection, deadline: deadline)
    }

    public func followLogs(
        profile: String?,
        initial: (ControlLogs) -> Void,
        event: (ControlLogEvent) -> Void
    ) throws(ControlClientError) {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: .logs, profile: profile, follow: true), to: connection, deadline: deadline)
        initial(try receiveLogs(from: connection, deadline: deadline))
        // Idle between frames for as long as the follow lasts; each frame
        // must complete once it starts. Only a followEnd frame ends the
        // follow successfully: a close without one means the app crashed or
        // dropped this connection.
        while true {
            switch try receiveFollowFrame(from: connection) {
            case .logEvent(let update): event(update)
            case .followEnd: return
            default: throw .protocolFailure
            }
        }
    }

    public func action(
        _ operation: ControlRequest.Operation,
        profile: String,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        guard operation == .connect || operation == .disconnect else { throw .protocolFailure }
        return try runAction(ControlRequest(operation: operation, profile: profile), tracked: false, accepted: { _ in }, progress: progress)
    }

    public func trackedConnect(
        profile: String,
        accepted: (String) -> Void,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        try runAction(ControlRequest(operation: .connectTracked, profile: profile), tracked: true, accepted: accepted, progress: progress)
    }

    public func disconnectAttempt(
        profile: String,
        attempt: String,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        guard ControlContract.isAttemptToken(attempt) else { throw .protocolFailure }
        return try runAction(
            ControlRequest(operation: .disconnectAttempt, profile: profile, attempt: attempt),
            tracked: false, accepted: { _ in }, progress: progress
        )
    }

    /// `tracked` is set for `connectTracked`: the answer must open with the
    /// requested attempt's token, given to `accepted`, and every token after
    /// it must be the same.
    private func runAction(
        _ request: ControlRequest,
        tracked: Bool,
        accepted: (String) -> Void,
        progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(request, to: connection, deadline: deadline)
        var token: String?
        switch try receive(from: connection, deadline: deadline) {
        case .actionBegin(let begin) where !tracked && begin.attempt == nil:
            progress(begin)
        case .trackedBegin(let begin, let attempt) where tracked && begin.attempt == nil:
            token = attempt
            accepted(attempt)
            progress(begin)
        default:
            throw .protocolFailure
        }
        // The wait for a final state may be long (a password the user types
        // in the app); each frame must complete once it starts.
        while true {
            switch try receiveFollowFrame(from: connection) {
            case .stateEvent(let state):
                guard state.attempt == nil || state.attempt == token else { throw .protocolFailure }
                progress(state)
            case .actionResult(let result):
                guard result.attempt == token, result.state.attempt == nil || result.state.attempt == token else {
                    throw .protocolFailure
                }
                return result
            case .followEnd: throw .appStoppedFirst
            default: throw .protocolFailure
            }
        }
    }

    public func createProfile(_ spec: ControlProfileSpec) throws(ControlClientError) -> ControlProfileCreated {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: .createProfile, profileSpec: spec), to: connection, deadline: deadline)
        guard case .profileCreated(let created) = try receive(from: connection, deadline: deadline) else {
            throw .protocolFailure
        }
        return created
    }

    public func renameProfile(_ selector: String, to newName: String) throws(ControlClientError) -> ControlProfileRenamed {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: .renameProfile, profile: selector, newName: newName), to: connection, deadline: deadline)
        guard case .profileRenamed(let renamed) = try receive(from: connection, deadline: deadline) else {
            throw .protocolFailure
        }
        return renamed
    }

    public func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: .showProfile, profile: selector), to: connection, deadline: deadline)
        guard case .profileSettings(let settings) = try receive(from: connection, deadline: deadline) else {
            throw .protocolFailure
        }
        return settings
    }

    public func helper(
        _ operation: ControlRequest.Operation,
        deadline: ControlDeadline?,
        progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? {
        guard operation.isHelper else { throw .protocolFailure }
        let connection = try open()
        defer { close(connection) }
        let answer = ControlDeadline.after(seconds: answerTimeoutSeconds)
        let first = deadline.map { ControlDeadline.earliest($0, answer) } ?? answer
        try send(ControlRequest(operation: operation), to: connection, deadline: first)
        guard case .helperBegin(let begin) = try receive(from: connection, deadline: first) else {
            throw .protocolFailure
        }
        guard progress(begin) else { return nil }
        // Registration may wait for a person's approval and removal for the
        // helper's cleanup; each frame must complete once it starts.
        while true {
            switch try receiveFollowFrame(from: connection, idle: deadline ?? .never) {
            case .helperEvent(let state): guard progress(state) else { return nil }
            case .helperResult(let result): return result
            case .followEnd: throw .appStoppedFirst
            default: throw .protocolFailure
            }
        }
    }

    public func quit(deadline: ControlDeadline) throws(ControlClientError) {
        try quit(ControlRequest(operation: .quit), deadline: deadline)
    }

    public func guardedQuit(attempt: String, deadline: ControlDeadline) throws(ControlClientError) {
        guard ControlContract.isAttemptToken(attempt) else { throw .protocolFailure }
        try quit(ControlRequest(operation: .quitGuarded, attempt: attempt), deadline: deadline)
    }

    private func quit(_ request: ControlRequest, deadline: ControlDeadline) throws(ControlClientError) {
        let connection = try open()
        var connected = true
        defer { if connected { close(connection) } }
        // The kernel's record of the peer, not a value the peer sends.
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(connection, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0 else { throw .posix(errno) }
        guard pid > 0 else { throw .protocolFailure }
        let exit = try exitWatcher.watch(pid)
        let first = ControlDeadline.earliest(deadline, .after(seconds: answerTimeoutSeconds))
        try send(request, to: connection, deadline: first)
        let answer: ControlResponse?
        do throws(ControlClientError) {
            answer = try receiveOrEnd(from: connection, deadline: first)
        } catch .timedOut where request.operation == .quitGuarded {
            // No acceptance in time (the app's timedOut answer or none at
            // all): the app may still have committed the quit.
            throw .quitUnconfirmed
        }
        close(connection)
        connected = false
        switch answer {
        case .quitAccepted?:
            try exit.wait(until: deadline)
        case .quitRefused(let refusal)? where request.operation == .quitGuarded:
            throw .quitRefused(refusal)
        case nil where request.operation == .quitGuarded:
            // Without its acceptance the guarded quit is not confirmed even
            // if the app then exits: another quit (the menu's, or a plain
            // one) may have won, so the attempt check never applied.
            throw .quitUnconfirmed
        case nil:
            // A clean close with no answer: the app may be exiting (the
            // kernel closes its sockets at exit) or may have dropped the
            // answer. Only the process's exit confirms the quit.
            do throws(ControlClientError) {
                try exit.wait(until: deadline)
            } catch .timedOut {
                throw .quitUnconfirmed
            }
        default:
            throw .protocolFailure
        }
    }

    private func receiveLogs(from connection: Int32, deadline: ControlDeadline) throws(ControlClientError) -> ControlLogs {
        guard case .logsBegin(let count) = try receive(from: connection, deadline: deadline) else {
            throw .protocolFailure
        }
        var profiles: [ControlProfileLog] = []
        for _ in 0..<count {
            guard case .profileLog(let log) = try receive(from: connection, deadline: deadline) else {
                throw .protocolFailure
            }
            profiles.append(log)
        }
        guard case .end(let ended) = try receive(from: connection, deadline: deadline), ended == count else {
            throw .protocolFailure
        }
        return ControlLogs(profiles: profiles)
    }

    private func open() throws(ControlClientError) -> Int32 {
        do {
            return try ControlConnector.connect(to: location)
        } catch {
            switch error {
            case .notListening: throw .appNotRunning
            case .untrusted, .pathTooLong: throw .untrustedEndpoint
            case .busy, .alreadyServed: throw .busy
            case .posix(let code): throw .posix(code)
            }
        }
    }

    private func send(_ request: ControlRequest, to fd: Int32, deadline: ControlDeadline) throws(ControlClientError) {
        guard let body = try? ControlCodec.encode(request) else { throw .protocolFailure }
        do {
            try ControlFrameIO.write(body, to: fd, deadline: deadline)
        } catch {
            // A full app writes a busy refusal and closes before reading, so
            // the write can fail first; the refusal is still readable and is
            // the real answer.
            if case .closed = error {
                _ = try receiveOrEnd(from: fd, deadline: deadline)
            }
            throw Self.map(error)
        }
    }

    /// The next frame; an error frame becomes the matching client error. A
    /// close here is a failure: an answer is always complete.
    private func receive(from fd: Int32, deadline: ControlDeadline) throws(ControlClientError) -> ControlResponse {
        guard let frame = try receiveOrEnd(from: fd, deadline: deadline) else { throw .protocolFailure }
        return frame
    }

    private func receiveFollowFrame(from fd: Int32, idle: ControlDeadline = .never) throws(ControlClientError) -> ControlResponse {
        let body: Data
        do {
            body = try ControlFrameIO.read(
                from: fd, maximumBytes: ControlContract.maximumResponseBytes,
                idle: idle, frameSeconds: ControlContract.followFrameSeconds
            )
        } catch {
            throw Self.map(error)
        }
        return try decode(body)
    }

    /// As ``receive(from:deadline:)``, but nil when the app closed the
    /// connection cleanly between frames.
    private func receiveOrEnd(from fd: Int32, deadline: ControlDeadline) throws(ControlClientError) -> ControlResponse? {
        let body: Data
        do {
            body = try ControlFrameIO.read(from: fd, maximumBytes: ControlContract.maximumResponseBytes, deadline: deadline)
        } catch {
            if case .closed(atBoundary: true) = error { return nil }
            throw Self.map(error)
        }
        return try decode(body)
    }

    /// Decodes a frame body; an error frame becomes the matching client error.
    private func decode(_ body: Data) throws(ControlClientError) -> ControlResponse {
        let response: ControlResponse
        do {
            response = try ControlCodec.decodeResponse(body)
        } catch {
            throw (error as? ControlDecodeError) == .unsupportedVersion ? .versionMismatch : .protocolFailure
        }
        if case .error(let refusal) = response {
            switch refusal.code {
            case .busy: throw .busy
            case .unsupportedVersion, .unknownOperation: throw .versionMismatch
            case .timedOut: throw .timedOut
            default: throw .refused(refusal)
            }
        }
        return response
    }

    private static func map(_ error: ControlIOError) -> ControlClientError {
        switch error {
        case .timedOut: return .timedOut
        case .closed, .tooLarge: return .protocolFailure
        case .posix(let code): return .posix(code)
        }
    }
}
