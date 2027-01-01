import Darwin
import Foundation
import Security
import TestFolders
import Testing
import VPNCore
@testable import LocalChecks

/// PRD #138, the app's side: a page asked for through a socket that is bound to a
/// tunnel. The loopback interface stands in for the tunnel, so nothing here says
/// which way a packet of a real VPN takes.
@Suite("Asking for a page through a tunnel", .timeLimit(.minutes(1)))
struct PageRelayTests {
    /// A period that a test ends: at once, or after some uses.
    final class Period: @unchecked Sendable {
        private let lock = NSLock()
        private var left: Int
        init(uses: Int = .max) { left = uses }

        func use(_ body: () -> Void) -> Bool {
            lock.withLock {
                guard left > 0 else { return false }
                left -= 1
                body()
                return true
            }
        }
    }

    final class Count: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        var value: Int { lock.withLock { count } }
        func add() { lock.withLock { count += 1 } }
    }

    /// A folder for the relay's own. Its name has two characters, because the path
    /// of a socket has room for 103.
    struct Place {
        private static let lock = NSLock()
        nonisolated(unsafe) private static var last = 9
        let path: String

        init() throws {
            let number = Self.lock.withLock { Self.last += 1; return Self.last }
            let folder = TestFolders.run.appendingPathComponent(String(number, radix: 36))
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            path = folder.path
        }

        var names: [String] { get throws { try FileManager.default.contentsOfDirectory(atPath: path) } }
    }

    static func binding(_ period: Period = Period()) throws -> TunnelBinding {
        TunnelBinding(path: try TunnelCheckTests.path(), whileCurrent: { period.use($0) })
    }

    static func plain(_ port: UInt16, _ place: Place, _ period: Period = Period()) async throws -> AttemptOutcome {
        let sockets = TunnelSockets(binding: try binding(period))
        return await sockets.ask(for: try WebsiteAddress("http://page.example.com:\(port)/status"), at: try address(loopback), folder: place.path)
    }

    /// Until something is true; false after ten seconds.
    static func wait(_ isTrue: () throws -> Bool) async throws -> Bool {
        for _ in 0..<1000 {
            if try isTrue() { return true }
            try await Task.sleep(for: .milliseconds(10))
        }
        return false
    }

    // MARK: The whole way

    @Test("the server gets the same request as without a tunnel, once, and nothing is left behind")
    func request() async throws {
        let server = try LocalServer(["HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 302 x\r\nLocation: /in\r\n\r\n"]), place = try Place()
        #expect(try await Self.plain(server.port, place) == WebsiteRequestTests.answered(302, .host("page.example.com")))
        #expect(server.connections == 1 && server.received == [
            "GET /status HTTP/1.1\r\nHost: page.example.com:\(server.port)\r\nUser-Agent: website-check\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ])
        #expect(try place.names.isEmpty)
    }

    @Test("a server that ends without an answer, or with something else, is seen as that")
    func otherAnswers() async throws {
        for (parts, expected) in [([], .observed(.noResponse)), (["SSH-2.0-server\r\n"], .observed(.invalidResponse))] as [([String], AttemptOutcome)] {
            // The server ends with its object, so that has to outlive the answer.
            let server = try LocalServer(parts), place = try Place()
            let seen = try await Self.plain(server.port, place)
            #expect(seen == expected)
            #expect(server.connections == 1)
            #expect(try place.names.isEmpty)
        }
    }

    @Test("only the certificate for the typed name is taken, and without it nothing is asked")
    func certificates() async throws {
        let certificates = try TestCertificates()
        try certificates.issuer("root")
        try certificates.server("good", for: "page.example.com", issuer: "root")
        try certificates.server("other", for: "other.example.com", issuer: "root")
        let root = try certificates.certificate("root")
        let sockets = TunnelSockets(binding: try Self.binding())
        for (name, anchors, expected) in [
            ("good", [root], WebsiteRequestTests.answered(200)), ("other", [root], .observed(.certificateNotTrusted)), ("good", [], .observed(.certificateNotTrusted)),
        ] as [(String, [SecCertificate], AttemptOutcome)] {
            let server = try LocalTLSServer(certificates, name), place = try Place()
            let site = try WebsiteAddress("https://page.example.com:\(server.port)/")
            #expect(await sockets.ask(for: site, at: try address(loopback), anchors: anchors, folder: place.path) == expected, "\(name)")
            let said = server.next()
            if expected == WebsiteRequestTests.answered(200) {
                #expect(said?.hasPrefix("asked page.example.com ") == true && said?.hasSuffix(" none") == true, "\(said ?? "-")")
            } else {
                #expect(said == "ended" || said == "asked page.example.com 0 none", "\(name): \(said ?? "-")")
            }
            #expect(try place.names.isEmpty)
        }
    }

    @Test("without a connection to the server there is no relay")
    func refused() async throws {
        let closed = try ClosedPort(type: SOCK_STREAM), place = try Place()
        #expect(try await Self.plain(closed.port, place) == .refused)
        #expect(try place.names.isEmpty)
        withExtendedLifetime(closed) {}
    }

    // MARK: The end of the period

    @Test("after the period no connection is made")
    func periodOverBefore() async throws {
        let server = try LocalServer(["HTTP/1.1 200 OK\r\n\r\n"]), place = try Place()
        #expect(try await Self.plain(server.port, place, Period(uses: 0)) == .notSent)
        #expect(try place.names.isEmpty)
        try await Task.sleep(for: .milliseconds(200))
        #expect(server.connections == 0)
    }

    @Test("a period that ends after the connection was made lets no byte of the request out")
    func periodOverAfterConnecting() async throws {
        let server = try LocalServer(["HTTP/1.1 200 OK\r\n\r\n"]), place = try Place()
        // The one use is the connection.
        #expect(try await Self.plain(server.port, place, Period(uses: 1)) == .notSent)
        #expect(try await Self.wait { !server.received.isEmpty })
        #expect(server.bytesReceived == 0 && server.happened.first == .left)
        #expect(try place.names.isEmpty)
    }

    @Test("a cancelled check leaves a silent server at once")
    func cancelled() async throws {
        // It reads a second request, and so notices that it is left.
        let server = try LocalServer(then: .follow), place = try Place()
        let run = Task { try await Self.plain(server.port, place) }
        #expect(try await Self.wait { server.happened == [.request] })
        run.cancel()
        #expect(try await run.value == .interrupted)
        #expect(try place.names.isEmpty)
        #expect(try await Self.wait { server.happened == [.request, .left] }, "\(server.happened)")
    }

    // MARK: The relay alone

    /// A relay to this server, and nobody at its other side yet.
    private static func relay(to port: UInt16, _ place: Place, _ period: Period = Period()) throws -> PageRelay {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0, SocketAddress(try address(loopback), port: port).connect(descriptor) == 0 else { throw POSIXError(.ECONNREFUSED) }
        let server = OpenSocket()
        server.take(descriptor)
        return try #require(PageRelay.start(server, tunnel: try binding(period), in: place.path))
    }

    /// Connects to the relay as Apple's part would.
    private static func connect(to path: String) throws -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(path.utf8CString)
        try #require(bytes.count <= MemoryLayout.size(ofValue: address.sun_path))
        withUnsafeMutableBytes(of: &address.sun_path) { target in bytes.withUnsafeBytes { target.copyMemory(from: $0) } }
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        var on: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            close(descriptor)
            throw POSIXError(.EINVAL)
        }
        var limit = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        let code = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard code == 0 else {
            close(descriptor)
            throw POSIXError(.ECONNREFUSED)
        }
        return descriptor
    }

    private static func readAll(_ descriptor: Int32) -> [UInt8]? {
        var all: [UInt8] = [], buffer = [UInt8](repeating: 0, count: 5000)
        while true {
            let count = recv(descriptor, &buffer, buffer.count, 0)
            // Only the end counts, not the limit of the wait.
            guard count > 0 else { return count == 0 ? all : nil }
            all += buffer.prefix(count)
        }
    }

    /// `FIONREAD`, which Swift does not import.
    private static let howMuchToRead: UInt = 0x4004_667F

    private static func isAdmitted(_ relay: PageRelay) async -> Bool {
        await withCheckedContinuation { continuation in relay.whenAdmitted { continuation.resume(returning: $0) } }
    }

    @Test("many blocks arrive unchanged and in order, also at a slow reader, and then the end")
    func copies() async throws {
        let text = (0..<20_000).map { "\($0)," }.joined()
        #expect(text.utf8.count > 6 * PageRelay.Block.size && text.utf8.count < PageRelay.maximumFromServer)
        let server = try LocalServer([text]), place = try Place()
        let relay = try Self.relay(to: server.port, place)
        // Also if the test ends early: its thread would wait forever.
        defer { relay.stop() }
        let app = try Self.connect(to: relay.path)
        defer { close(app) }
        #expect(await Self.isAdmitted(relay))
        // The socket's name is gone while the connection goes on.
        #expect(try place.names.isEmpty)
        let request = "question\r\n\r\n"
        #expect(send(app, request, request.utf8.count, 0) == request.utf8.count)
        // Nothing is read until what has come no longer grows: the relay cannot
        // write the rest.
        var arrived: Int32 = 0, before: Int32 = -1
        while arrived == 0 || arrived != before {
            before = arrived
            try await Task.sleep(for: .milliseconds(200))
            try #require(ioctl(app, Self.howMuchToRead, &arrived) == 0)
        }
        #expect(arrived < text.utf8.count)
        #expect(Self.readAll(app) == Array(text.utf8))
        #expect(await relay.finish() == .serverEnded)
        #expect(server.received == [request])
    }

    @Test("the relay says whether it was told to end or the app's side was closed, and when it closed")
    func whoEndedIt() async throws {
        for isTold in [true, false] {
            let server = try LocalServer(then: .follow), place = try Place()
            let relay = try Self.relay(to: server.port, place)
            defer { relay.stop() }
            let app = try Self.connect(to: relay.path)
            #expect(await Self.isAdmitted(relay))
            #expect(relay.closed == nil)
            let before = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)
            if isTold { relay.stop() } else { close(app) }
            #expect(await relay.whenOver() == (isTold ? .stopped : .appEnded))
            let closed = try #require(relay.closed)
            #expect(before <= closed && closed <= clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW))
            if isTold { close(app) }
            withExtendedLifetime(server) {}
        }
    }

    @Test("a server that sends too much is cut off")
    func tooMuch() async throws {
        let server = try LocalServer([String(repeating: "a", count: PageRelay.maximumFromServer + 1)]), place = try Place()
        let relay = try Self.relay(to: server.port, place)
        // Also if the test ends early: its thread would wait forever.
        defer { relay.stop() }
        let app = try Self.connect(to: relay.path)
        defer { close(app) }
        #expect(send(app, "\r\n\r\n", 4, 0) == 4)
        let received = try #require(Self.readAll(app))
        #expect(received.count <= PageRelay.maximumFromServer)
        #expect(await relay.finish() == .tooMuch)
        withExtendedLifetime(server) {}
    }

    @Test("an answer that comes after the period is not handed on")
    func lateAnswer() async throws {
        // It answers as soon as it is asked. The one use is the question.
        let server = try LocalServer(["late"]), place = try Place()
        let relay = try Self.relay(to: server.port, place, Period(uses: 1))
        defer { relay.stop() }
        let app = try Self.connect(to: relay.path)
        defer { close(app) }
        #expect(send(app, "\r\n\r\n", 4, 0) == 4)
        #expect(Self.readAll(app) == [])
        #expect(await relay.finish() == .periodOver)
        #expect(server.received == ["\r\n\r\n"])
    }

    @Test("another process that comes first gets nothing, and nobody comes after it")
    func otherProcess() async throws {
        let server = try LocalServer(), place = try Place()
        let relay = try Self.relay(to: server.port, place)
        // Also if the test ends early: its thread would wait forever.
        defer { relay.stop() }
        let process = Process(), input = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
        process.arguments = ["-U", relay.path]
        (process.standardInput, process.standardOutput, process.standardError) = (input, FileHandle.nullDevice, FileHandle.nullDevice)
        // The relay may have turned it away before the write, and then it is gone.
        try #require(fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0)
        try process.run()
        defer { process.terminate() }
        try? input.fileHandleForWriting.write(contentsOf: Data("stranger\r\n\r\n".utf8))
        #expect(await Self.isAdmitted(relay) == false)
        #expect(await relay.finish() == .failed)
        #expect(try place.names.isEmpty)
        #expect(throws: POSIXError.self) { try Self.connect(to: relay.path) }
        #expect(try await Self.wait { !server.received.isEmpty })
        #expect(server.bytesReceived == 0)
    }

    @Test("a relay that nobody comes to ends when it is told to, and says so to whoever waits")
    func nobody() async throws {
        let server = try LocalServer(), place = try Place()
        let relay = try Self.relay(to: server.port, place)
        // Also if the test ends early: its thread would wait forever.
        defer { relay.stop() }
        #expect(try place.names.count == 1)
        // Everybody who asks before the end is answered.
        let answers = AsyncStream.makeStream(of: Bool.self), answered = Count()
        for _ in 0..<2 {
            relay.whenAdmitted {
                answers.continuation.yield($0)
                answered.add()
            }
        }
        let ends = AsyncStream.makeStream(of: PageRelay.End.self), count = Count()
        for _ in 0..<2 {
            Task {
                ends.continuation.yield(await relay.whenOver())
                count.add()
            }
        }
        // Both wait before it is told to end. The limits keep a lost one from
        // holding up the test.
        try #require(try await Self.wait { relay.waiting == 2 })
        relay.stop()
        try #require(try await Self.wait { count.value == 2 })
        var seen: [PageRelay.End] = []
        for await end in ends.stream.prefix(2) { seen.append(end) }
        #expect(seen == [.stopped, .stopped])
        try #require(try await Self.wait { answered.value == 2 })
        var heard: [Bool] = []
        for await answer in answers.stream.prefix(2) { heard.append(answer) }
        #expect(heard == [false, false])
        // Told again, and asked again, it says the same.
        relay.stop()
        #expect(await relay.finish() == .stopped)
        #expect(await Self.isAdmitted(relay) == false)
        #expect(try place.names.isEmpty)
        withExtendedLifetime(server) {}
    }

    // MARK: The folder

    @Test("only this user can open the folder, and a path that is too long is refused")
    func folder() throws {
        let place = try Place()
        let folder = try #require(RelayFolder(in: place.path))
        let listener = folder.listen()
        #expect(listener >= 0)
        close(listener)
        let name = try #require(try place.names.first)
        let mode = try FileManager.default.attributesOfItem(atPath: place.path + "/" + name)[.posixPermissions] as? Int
        #expect(mode == 0o700)
        folder.remove()
        #expect(try place.names.isEmpty)

        let long = place.path + "/" + String(repeating: "a", count: 60)
        try FileManager.default.createDirectory(atPath: long, withIntermediateDirectories: false)
        let refused = try #require(RelayFolder(in: long))
        #expect(refused.listen() == -1)
        refused.remove()
        #expect(try FileManager.default.contentsOfDirectory(atPath: long).isEmpty)
        #expect(RelayFolder(in: place.path + "/missing") == nil)
    }

    @Test("an old folder that an app left is removed, and nothing else")
    func leftOver() throws {
        let place = try Place(), files = FileManager.default
        func make(_ name: String, mode: Int = 0o700) throws {
            try files.createDirectory(atPath: place.path + "/" + name, withIntermediateDirectories: false)
            try files.setAttributes([.posixPermissions: mode], ofItemAtPath: place.path + "/" + name)
        }
        let left = try #require(RelayFolder(in: place.path))
        close(left.listen())
        let own = try #require(try place.names.first)
        try make("zeo-p.empty1")
        try make("zeo-p.open12", mode: 0o755)
        try make("zeo-p.longer1")
        try make("other.abcdef")
        try make("zeo-p.filled")
        #expect(files.createFile(atPath: place.path + "/zeo-p.filled/s", contents: Data()))
        // A real socket, but not alone.
        let shared = try #require(RelayFolder(in: place.path))
        close(shared.listen())
        #expect(files.createFile(atPath: (shared.socketPath as NSString).deletingLastPathComponent + "/more", contents: Data()))
        let sharedName = ((shared.socketPath as NSString).deletingLastPathComponent as NSString).lastPathComponent
        try files.createSymbolicLink(atPath: place.path + "/zeo-p.linked", withDestinationPath: place.path + "/other.abcdef")
        let kept: Set = ["zeo-p.open12", "zeo-p.longer1", "other.abcdef", "zeo-p.filled", "zeo-p.linked", sharedName]

        // Too young: it can belong to a check that runs.
        RelayFolder.removeOld(in: place.path)
        #expect(try Set(place.names) == kept.union([own, "zeo-p.empty1"]))
        RelayFolder.removeOld(in: place.path, now: time(nil) + RelayFolder.oldAge + 1)
        #expect(try Set(place.names) == kept)
        #expect(files.fileExists(atPath: place.path + "/zeo-p.filled/s") && files.fileExists(atPath: shared.socketPath))
    }
}
