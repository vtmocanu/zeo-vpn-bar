import AppControl
import Darwin
import Foundation
import Testing

/// A short private base under /tmp, so socket paths fit `sun_path` (104
/// bytes). The endpoint directory itself (`ep`) is left for the code under
/// test to create.
final class ScratchDirectory {
    let base: String

    init() throws {
        var template = Array("/tmp/zc-XXXXXX".utf8CString)
        let made = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }
        let pointer = try #require(made)
        base = String(cString: pointer)
    }

    var location: ControlEndpointLocation { ControlEndpointLocation(directory: base + "/ep") }

    func remove() {
        // Restore modes so a test that narrowed or widened them cannot block
        // the cleanup.
        chmod(base + "/ep", 0o700)
        try? FileManager.default.removeItem(atPath: base)
    }

    deinit { remove() }
}

/// A value shared between a test and the threads it starts.
final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func get() -> Value { lock.withLock { value } }
    func set(_ newValue: Value) { lock.withLock { value = newValue } }
    func mutate<T>(_ body: (inout Value) -> T) -> T { lock.withLock { body(&value) } }
}

/// Runs `body` on a dedicated thread; `wait` returns whether it finished in
/// time.
final class BackgroundRun: @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)

    init(_ body: @escaping @Sendable () -> Void) {
        let done = done
        let thread = Thread {
            body()
            done.signal()
        }
        thread.start()
    }

    func wait(seconds: Double) -> Bool {
        done.wait(timeout: .now() + seconds) == .success
    }
}

/// Polls `condition` until it holds or `seconds` pass.
func eventually(seconds: Double = 5, _ condition: () -> Bool) -> Bool {
    let limit = Date(timeIntervalSinceNow: seconds)
    while Date() < limit {
        if condition() { return true }
        usleep(10_000)
    }
    return condition()
}

/// A connected, nonblocking `AF_UNIX` stream pair.
func makeSocketPair() throws -> (Int32, Int32) {
    var fds: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
    for fd in fds {
        try #require(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0)
        try #require(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0)
        var on: Int32 = 1
        try #require(setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0)
    }
    return (fds[0], fds[1])
}

/// Hangs up one end so its peer sees the close even if a process spawned by
/// a concurrent test inherited a duplicate of the descriptor (macOS has no
/// atomic close-on-exec for sockets). Use this, not `close`, wherever the
/// close itself is the event under test.
func hangUp(_ fd: Int32) {
    shutdown(fd, SHUT_RDWR)
    close(fd)
}

/// Writes raw bytes, failing the test if they do not all go out at once.
func writeRaw(_ bytes: [UInt8], to fd: Int32) throws {
    let written = bytes.withUnsafeBytes { Darwin.send(fd, $0.baseAddress!, bytes.count, 0) }
    try #require(written == bytes.count)
}

func lengthPrefix(_ length: UInt32) -> [UInt8] {
    [UInt8(length >> 24), UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
}

/// A raw request frame body, bypassing the encoder.
func rawBody(_ json: String) -> Data { Data(json.utf8) }

/// Reads and decodes one response frame from a raw connection.
func readResponse(from fd: Int32, seconds: Int = 5) throws -> ControlResponse {
    let body = try ControlFrameIO.read(
        from: fd, maximumBytes: ControlContract.maximumResponseBytes, deadline: .after(seconds: seconds)
    )
    return try ControlCodec.decodeResponse(body)
}

/// A handler that answers from a closure and records what it saw.
final class FakeHandler: ControlRequestHandling, @unchecked Sendable {
    typealias Answerer = @Sendable (ControlRequest) -> ControlAnswer

    private let answerer: Answerer
    let requests = Locked<[ControlRequest]>([])

    init(_ answerer: @escaping Answerer) { self.answerer = answerer }

    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer {
        requests.mutate { $0.append(request) }
        return answerer(request)
    }
}

/// A listener plus a started server on a scratch endpoint. `stop()` is
/// idempotent and also runs on deinit.
final class RunningServer {
    let scratch: ScratchDirectory
    let server: ControlServer
    var location: ControlEndpointLocation { scratch.location }
    var client: ControlSocketClient { ControlSocketClient(location: location, answerTimeoutSeconds: 30) }

    init(handler: any ControlRequestHandling, limits: ControlServer.Limits = RunningServer.testLimits) throws {
        scratch = try ScratchDirectory()
        let listener = try ControlListener(location: scratch.location)
        server = ControlServer(listener: listener, handler: handler, limits: limits)
        try server.start()
    }

    /// Generous deadlines: a test that needs a timeout passes its own small
    /// one; everything else must survive a TSan run on a heavily loaded
    /// machine, where a trivial answer once took longer than 5 s.
    static let testLimits = ControlServer.Limits(
        maximumConnections: 4, maximumFollowers: 3, requestTimeoutSeconds: 30,
        writeTimeoutSeconds: 30, followIdleCheckSeconds: 0.1
    )

    static func limits(
        connections: Int = 4, followers: Int = 3, requestTimeout: Int = 30, writeTimeout: Int = 30
    ) -> ControlServer.Limits {
        ControlServer.Limits(
            maximumConnections: connections, maximumFollowers: followers, requestTimeoutSeconds: requestTimeout,
            writeTimeoutSeconds: writeTimeout, followIdleCheckSeconds: 0.1
        )
    }

    @discardableResult
    func stop() -> Bool { server.stop(timeout: 10) }

    /// A raw connection for frames the client would never send.
    func connectRaw() throws -> Int32 { try ControlConnector.connect(to: location) }

    deinit { server.stop(timeout: 10) }
}

// MARK: Fixtures

enum Fixture {
    static let app = ControlAppStatus(store: "ready", helperText: "Helper ready")

    static func profile(_ index: Int) -> ControlProfileStatus {
        ControlProfileStatus(
            id: "p-\(index)", name: "Profile \(index)", backend: "openConnect",
            state: "disconnected", stateText: "Disconnected"
        )
    }

    static func statusFrames(_ profiles: [ControlProfileStatus], endCount: Int? = nil) -> [ControlResponse] {
        [.statusBegin(app, profileCount: profiles.count)] + profiles.map { .profileStatus($0) }
            + [.end(profileCount: endCount ?? profiles.count)]
    }

    static let emptyLogsFrames: [ControlResponse] = [.logsBegin(profileCount: 0), .end(profileCount: 0)]

    static func event(_ line: String) -> ControlLogEvent {
        ControlLogEvent(id: "p-1", name: "Profile 1", lines: [line])
    }
}
