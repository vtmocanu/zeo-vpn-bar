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
    /// A system call failed with this errno.
    case posix(Int32)
}

/// One exchange with the running app. The tool makes one connection per
/// command.
public protocol ControlTransport: Sendable {
    func status() throws(ControlClientError) -> ControlStatus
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
}

/// The production transport over the Unix socket.
public struct ControlSocketClient: ControlTransport {
    public let location: ControlEndpointLocation
    public let answerTimeoutSeconds: Int

    public init(location: ControlEndpointLocation, answerTimeoutSeconds: Int = 10) {
        self.location = location
        self.answerTimeoutSeconds = answerTimeoutSeconds
    }

    public func status() throws(ControlClientError) -> ControlStatus {
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: .status), to: connection, deadline: deadline)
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
        guard operation.requiresProfile else { throw .protocolFailure }
        let connection = try open()
        defer { close(connection) }
        let deadline = ControlDeadline.after(seconds: answerTimeoutSeconds)
        try send(ControlRequest(operation: operation, profile: profile), to: connection, deadline: deadline)
        guard case .actionBegin(let begin) = try receive(from: connection, deadline: deadline) else {
            throw .protocolFailure
        }
        progress(begin)
        // The wait for a final state may be long (a password the user types
        // in the app); each frame must complete once it starts.
        while true {
            switch try receiveFollowFrame(from: connection) {
            case .stateEvent(let state): progress(state)
            case .actionResult(let result): return result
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
