import Darwin
import Foundation
import LiveFixtureGateway
import OpenConnectRunnerTestSupport
import TestFolders
import Testing

/// Real monotonic time plus an offset a test can move forward.
final class OffsetClock: LiveGatewayClock, @unchecked Sendable {
    private let lock = NSLock()
    private var offset: Int64 = 0
    func advance(milliseconds: Int64) { lock.withLock { offset += milliseconds } }
    func milliseconds() -> Int64 { SystemMonotonicClock().milliseconds() + lock.withLock { offset } }
}

final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [LiveGatewayEvent] = []
    private var lines: [String] = []
    func record(slot: String, event: LiveGatewayEvent) {
        lock.withLock {
            entries.append(event)
            lines.append(LiveGatewayOutput.eventLine(slot: slot, event: event))
        }
    }
    var events: [LiveGatewayEvent] { lock.withLock { entries } }
    var rendered: [String] { lock.withLock { lines } }
}

/// A private 0700 state directory, removed afterwards.
final class TemporaryStateDirectory: @unchecked Sendable {
    let url: URL
    init() throws {
        url = TestFolders.run.appendingPathComponent("live-fixture-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: 0o700)])
    }
    var path: String { url.path }
    func file(_ name: String) -> String { url.appendingPathComponent(name).path }
    deinit { try? FileManager.default.removeItem(at: url) }
}

/// Short bounds so deadline tests finish quickly.
func testLimits() -> LiveGatewayLimits {
    var limits = LiveGatewayLimits()
    limits.handshakeMilliseconds = 3_000
    limits.firstByteMilliseconds = 3_000
    limits.requestMilliseconds = 3_000
    limits.frameMilliseconds = 3_000
    limits.tunnelIdleMilliseconds = 10_000
    limits.pollSliceMilliseconds = 100
    return limits
}

/// For the real runners. The server drops a handshake that is not done in time,
/// and the runner then calls the gateway unreachable. On a busy Mac the three
/// seconds of `testLimits` can pass between two steps.
func patientLimits() -> LiveGatewayLimits {
    var limits = testLimits()
    limits.handshakeMilliseconds = 30_000
    limits.firstByteMilliseconds = 30_000
    limits.requestMilliseconds = 30_000
    limits.frameMilliseconds = 30_000
    return limits
}

/// One slot (A unless given) on a free port, its run on its own thread.
final class LiveHarness: @unchecked Sendable {
    let directory: TemporaryStateDirectory
    let server: LiveSlotServer
    let run: LiveGatewayRun
    let log = EventLog()
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var outcome: LiveGatewayStop?

    init(slot: LiveSlotConfiguration = .slotA, limits: LiveGatewayLimits = testLimits(),
         clock: any LiveGatewayClock = SystemMonotonicClock(), input: Int32? = nil, answersDNS: Bool = false,
         prepare: (TemporaryStateDirectory) throws -> Void = { _ in }) throws {
        directory = try TemporaryStateDirectory()
        try prepare(directory)
        let state = try LiveStateDirectory(path: directory.path)
        let identity = try LiveSlotIdentity(directory: state, slot: slot, limits: limits)
        server = try LiveSlotServer(slot: slot.on(port: 0), identity: identity,
                                    limits: limits, clock: clock, answersDNS: answersDNS)
        run = try LiveGatewayRun(servers: [server], limits: limits, clock: clock)
        Thread { [run, log] in
            let stop = run.run(input: input) { log.record(slot: $0, event: $1) }
            self.lock.withLock { self.outcome = stop }
            self.done.signal()
        }.start()
    }

    var port: UInt16 { server.port }

    func waitForEnd(seconds: Double = 10) -> LiveGatewayStop? {
        guard done.wait(timeout: .now() + seconds) == .success else { return nil }
        return lock.withLock { outcome }
    }

    func stop() -> LiveGatewayStop? {
        run.requestStop()
        return waitForEnd()
    }
}

enum ClientFailure: Error { case connect(Int32), send(Int32) }

/// A TLS client that trusts any certificate, for driving the slot directly.
final class LiveTestClient {
    let pointer: OpaquePointer
    init(port: UInt16) throws {
        var error: Int32 = 0
        guard let created = live_gateway_client_connect(port, 5_000, &error) else { throw ClientFailure.connect(error) }
        pointer = created
    }
    deinit { live_gateway_client_free(pointer) }

    var peerPin: String { String(cString: live_gateway_client_peer_pin(pointer)) }

    @discardableResult
    func send(_ bytes: [UInt8]) -> Int32 {
        bytes.withUnsafeBytes { live_gateway_client_send(pointer, $0.baseAddress, $0.count, 5_000) }
    }

    func send(_ text: String) throws {
        let result = send(Array(text.utf8))
        guard result == 0 else { throw ClientFailure.send(result) }
    }

    /// One read: bytes, 0 bytes on end of stream, or nil on timeout or error.
    func receive(max: Int = 65_536, timeout: Int32 = 5_000) -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: max)
        let count = buffer.withUnsafeMutableBytes { live_gateway_client_recv(pointer, $0.baseAddress, $0.count, timeout) }
        guard count >= 0 else { return nil }
        return Array(buffer.prefix(count))
    }

    /// Exactly count bytes, or nil.
    func receive(exactly count: Int, timeout: Int32 = 5_000) -> [UInt8]? {
        var bytes: [UInt8] = []
        while bytes.count < count {
            guard let chunk = receive(max: count - bytes.count, timeout: timeout), !chunk.isEmpty else { return nil }
            bytes += chunk
        }
        return bytes
    }

    /// Everything until the server closes; nil if it never closes in time.
    func receiveUntilClosed(timeout: Int32 = 5_000) -> [UInt8]? {
        var bytes: [UInt8] = []
        while true {
            guard let chunk = receive(timeout: timeout) else { return nil }
            if chunk.isEmpty { return bytes }
            bytes += chunk
        }
    }

    /// The server closed (end of stream or a reset) within the timeout.
    func closedByServer(timeout: Int32 = 5_000) -> Bool {
        var buffer = [UInt8](repeating: 0, count: 1_024)
        let count = buffer.withUnsafeMutableBytes { live_gateway_client_recv(pointer, $0.baseAddress, $0.count, timeout) }
        return count == 0 || (count < 0 && count != -Int(ETIMEDOUT))
    }
}

/// A plain TCP connection: true if the server closes it within the timeout.
/// Anything the server sends first (a TLS alert) is drained.
func tcpClosedByServer(port: UInt16, sending bytes: [UInt8] = [], timeout: Int32 = 5_000) throws -> Bool {
    let descriptor = live_gateway_tcp_connect(port, 5_000)
    guard descriptor >= 0 else { throw ClientFailure.connect(descriptor) }
    defer { close(descriptor) }
    if !bytes.isEmpty { _ = bytes.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) } }
    let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int(timeout)))
    while ContinuousClock.now < deadline {
        var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        guard poll(&ready, 1, 50) >= 0 else { return false }
        if ready.revents == 0 { continue }
        var buffer = [UInt8](repeating: 0, count: 512)
        let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
        if count == 0 || (count < 0 && errno == ECONNRESET) { return true }
        if count < 0 && errno != EAGAIN && errno != EINTR { return false }
    }
    return false
}

struct HTTPResponse {
    let status: Int
    let head: String
    let body: String

    init?(_ bytes: [UInt8]) {
        let text = String(decoding: bytes, as: UTF8.self)
        guard let split = text.range(of: "\r\n\r\n") else { return nil }
        head = String(text[..<split.lowerBound])
        body = String(text[split.upperBound...])
        let parts = head.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2, let code = Int(parts[1]) else { return nil }
        status = code
    }

    var loginCookie: String? {
        guard let line = head.components(separatedBy: "\r\n").first(where: { $0.hasPrefix("Set-Cookie: webvpnlogin=") })
        else { return nil }
        return String(line.dropFirst("Set-Cookie: ".count).prefix { $0 != ";" })
    }

    var sessionToken: String? {
        guard let start = body.range(of: "<session-token>"), let end = body.range(of: "</session-token>") else { return nil }
        return String(body[start.upperBound..<end.lowerBound])
    }
}

func post(_ body: String, cookie: String? = nil) -> String {
    var request = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/xml\r\n"
    if let cookie { request += "Cookie: \(cookie)\r\n" }
    return request + "Content-Length: \(body.utf8.count)\r\n\r\n" + body
}

let initBody = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\"><version who=\"vpn\">fixture</version></config-auth>"

func challengeBody(answer: String) -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\"><auth><code>\(answer)</code></auth></config-auth>"
}

func replyBody(username: String, password: String) -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\"><auth><username>\(username)</username><password>\(password)</password></auth></config-auth>"
}

/// One request on its own connection, as the client library does.
func exchange(_ port: UInt16, _ request: String) throws -> HTTPResponse? {
    let client = try LiveTestClient(port: port)
    try client.send(request)
    return client.receiveUntilClosed().flatMap(HTTPResponse.init)
}

/// The two login rounds; returns the session token.
func login(_ port: UInt16, username: String = "fixture-user", password: String = "fixture-password") throws -> HTTPResponse? {
    guard let form = try exchange(port, post(initBody)), let cookie = form.loginCookie else { return nil }
    return try exchange(port, post(replyBody(username: username, password: password), cookie: cookie))
}

func connectRequest(token: String) -> String {
    "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: localhost\r\nCookie: webvpn=\(token)\r\nX-CSTP-Version: 1\r\n\r\n"
}

func loopbackHost() -> String {
    var buffer = [CChar](repeating: 0, count: 32)
    _ = live_gateway_loopback_host(&buffer, buffer.count)
    return buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
}

/// Polls `condition` every 20 ms until it holds or `seconds` pass.
func eventually(seconds: Double, _ condition: () -> Bool) -> Bool {
    let limit = Date(timeIntervalSinceNow: seconds)
    while Date() < limit {
        if condition() { return true }
        usleep(20_000)
    }
    return condition()
}
