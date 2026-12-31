import Darwin
import Foundation
import Network
import Testing
import VPNCore
@testable import LocalChecks

/// PRD "Website Answers": the real request, against servers on the loopback
/// address only.
@Suite("Asking for a page", .timeLimit(.minutes(1)))
struct WebsiteRequestTests {
    static func plain(_ server: LocalServer, _ path: String = "/") async throws -> AttemptOutcome {
        await WebsiteRequest.run(try WebsiteAddress("http://page.example.com:\(server.port)\(path)"), at: try address(loopback))
    }

    static func answered(_ status: Int, _ redirect: CheckObservation.Redirect? = nil) -> AttemptOutcome {
        .observed(.answered(status: status, redirect: redirect))
    }

    // MARK: Without encryption

    @Test("the whole request is this, once, and nothing of the user is in it")
    func request() async throws {
        let server = try LocalServer(["HTTP/1.1 200 OK\r\n\r\n"])
        #expect(try await Self.plain(server, "/status") == Self.answered(200))
        #expect(server.received == [
            "GET /status HTTP/1.1\r\nHost: page.example.com:\(server.port)\r\nUser-Agent: website-check\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        ])
    }

    @Test("each kind of answer", arguments: [
        (["HTTP/1.1 204 No Content\r\n\r\n"], .answered(status: 204, redirect: nil)), (["HTTP/1.1 503 Busy\r\nA: b\r\n\r\nbody"], .answered(status: 503, redirect: nil)),
        (["HTTP/1.1 401 x\r\nWWW-Authenticate: Basic realm=x\r\n\r\n"], .answered(status: 401, redirect: nil)),
        (["HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 2", "00 OK\r\nA: b", "\r\n\r", "\n"], .answered(status: 200, redirect: nil)),
        (["HTTP/1.1 304 x\r\nLocation: /a\r\n\r\n"], .answered(status: 304, redirect: nil)), (["HTTP/1.1 302 x\r\n\r\n"], .answered(status: 302, redirect: .unnamed)),
        (["HTTP/1.1 302 x\r\nLocation: /a\r\nLocation: /b\r\n\r\n"], .answered(status: 302, redirect: .unnamed)),
        (["HTTP/1.1 307 x\r\nLocation: /in\r\n\r\n"], .answered(status: 307, redirect: .host("page.example.com"))),
        (["SSH-2.0-server\r\n"], .invalidResponse), (["HTTP/1.1 200 OK\r\nA: b\r\n"], .invalidResponse), ([], .noResponse),
        ([String(repeating: "a", count: ResponseHead.maximumBytes + 1)], .invalidResponse),
    ] as [([String], CheckObservation)])
    func answers(parts: [String], observation: CheckObservation) async throws {
        #expect(try await Self.plain(try LocalServer(parts)) == .observed(observation))
    }

    @Test("a redirect names its host, and nothing is sent there")
    func redirect() async throws {
        let target = try LocalServer(["HTTP/1.1 200 OK\r\n\r\n"])
        let server = try LocalServer(["HTTP/1.1 302 Found\r\nLocation: http://\(loopback):\(target.port)/in\r\n\r\n"])
        #expect(try await Self.plain(server) == Self.answered(302, .host(loopback)))
        try await Task.sleep(for: .milliseconds(200))
        #expect(target.connections == 0 && server.connections == 1)
    }

    @Test("a closed port refuses, and a silent server is left when the check is cancelled")
    func refusedAndSilent() async throws {
        let closed = try ClosedPort(type: SOCK_STREAM)
        #expect(await WebsiteRequest.run(try WebsiteAddress("http://page.example.com:\(closed.port)"), at: try address(loopback)) == .refused)
        withExtendedLifetime(closed) {}

        let silent = try LocalServer(then: .wait)
        let site = try WebsiteAddress("http://page.example.com:\(silent.port)"), host = try address(loopback)
        let run = Task { await WebsiteRequest.run(site, at: host) }
        while silent.received.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        run.cancel()
        #expect(await run.value == .interrupted)
        let early = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await WebsiteRequest.run(site, at: host)
        }
        #expect(await early.value == .interrupted)
    }

    @Test("a connection that failed is over, also if nothing more is heard of it")
    func failedAlone() async throws {
        // Never started, so the system calls nothing.
        let request = try #require(WebsiteRequest(try WebsiteAddress("http://page.example.com:9"), at: try address(loopback)))
        let outcome = await withCheckedContinuation { continuation in
            request.queue.async {
                #expect(request.wait(continuation))
                request.changed(to: .failed(.posix(.ENETDOWN)))
            }
        }
        #expect(outcome == .failed)
        // A late end changes nothing: a second answer would stop the test run.
        request.queue.sync { request.changed(to: .cancelled) }
    }

    @Test("a direct connection is preferred, and a proxy that is used anyway is not asked for the page")
    func proxy() async throws {
        let direct = try #require(WebsiteRequest(try WebsiteAddress("http://page.example.com"), at: try address(loopback)))
        #expect(direct.connection.parameters.preferNoProxies)

        let proxy = try LocalProxy()
        let port = try #require(NWEndpoint.Port(rawValue: proxy.port))
        var configuration = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: .ipv4(.loopback), port: port))
        configuration.allowFailover = false
        // An address for documentation: only the proxy hears of it.
        let outcome = await WebsiteRequest.run(try WebsiteAddress("http://page.example.com/secret"), at: try address("192.0.2.1"), proxies: [configuration])
        // The proxy was asked to connect and agreed, so only the check itself can
        // have stopped. The second entry is what came after that: nothing.
        #expect(outcome == .failed)
        for _ in 0..<200 where proxy.received.count < 2 { try await Task.sleep(for: .milliseconds(10)) }
        let received = proxy.received
        #expect(received.count == 2 && received.first?.hasPrefix("CONNECT 192.0.2.1:80 ") == true && received.last == "", "\(received)")
        #expect(proxy.happened == [.request, .wrote, .left])
    }

    // MARK: Encrypted

    private static func ask(
        _ server: LocalTLSServer, _ certificates: TestCertificates, trusting issuer: String?, host: String = "page.example.com"
    ) async throws -> AttemptOutcome {
        await WebsiteRequest.run(
            try WebsiteAddress("https://\(host):\(server.port)/"), at: try address(loopback), anchors: try issuer.map { [try certificates.certificate($0)] } ?? []
        )
    }

    @Test("a trusted certificate for the typed name or address is taken, and the server is told the name only")
    func trusted() async throws {
        let certificates = try TestCertificates()
        try certificates.issuer("root")
        try certificates.server("name", for: "page.example.com", issuer: "root")
        try certificates.server("number", for: loopback, issuer: "root")
        let name = try LocalTLSServer(certificates, "name")
        #expect(try await Self.ask(name, certificates, trusting: "root") == Self.answered(200))
        #expect(name.next()?.hasPrefix("asked page.example.com ") == true)
        let number = try LocalTLSServer(certificates, "number")
        #expect(try await Self.ask(number, certificates, trusting: "root", host: loopback) == Self.answered(200))
        #expect(number.next()?.hasPrefix("asked None ") == true)
    }

    @Test("an expired, a foreign and an unknown certificate are refused before anything is asked")
    func refusedCertificates() async throws {
        let certificates = try TestCertificates()
        try certificates.issuer("root")
        try certificates.server("expired", for: "page.example.com", issuer: "root", isExpired: true)
        try certificates.server("other", for: "other.example.com", issuer: "root")
        try certificates.server("good", for: "page.example.com", issuer: "root")
        for (name, issuer) in [("expired", "root"), ("other", "root"), ("good", nil)] as [(String, String?)] {
            let server = try LocalTLSServer(certificates, name)
            #expect(try await Self.ask(server, certificates, trusting: issuer) == .observed(.certificateNotTrusted), "\(name)")
            let said = server.next()
            #expect(said == "ended" || said == "asked page.example.com 0 none", "\(name): \(said ?? "-")")
        }
    }

    @Test("a server that asks for a client certificate gets none")
    func noClientCertificate() async throws {
        let certificates = try TestCertificates()
        try certificates.issuer("root")
        try certificates.server("good", for: "page.example.com", issuer: "root")
        let server = try LocalTLSServer(certificates, "good", kind: .asks)
        // The app gives that answer itself, and only to a server that asks. macOS may want it more than once for one connection.
        for (server, asks) in [(server, true), (try LocalTLSServer(certificates, "good"), false)] {
            let site = try WebsiteAddress("https://page.example.com:\(server.port)/")
            let request = try #require(WebsiteRequest(site, at: try address(loopback), anchors: [try certificates.certificate("root")]))
            let outcome = await withCheckedContinuation { continuation in
                request.queue.async {
                    if request.wait(continuation) { request.connection.start(queue: request.queue) }
                }
            }
            #expect(outcome == Self.answered(200))
            let declined = try #require(request.queue.sync { request.trust?.declined })
            #expect((declined > 0) == asks, "\(declined)")
        }
        let said = server.next()
        #expect(said?.hasPrefix("asked page.example.com ") == true && said?.hasSuffix(" none") == true, "\(said ?? "-")")
    }

    @Test("a missing issuer and the state of a certificate are not fetched")
    func fetchesNothing() async throws {
        let certificates = try TestCertificates()
        let issuers = try LocalServer(["HTTP/1.1 404 x\r\n\r\n"]), states = try LocalServer(["HTTP/1.1 404 x\r\n\r\n"])
        let links = [
            "authorityInfoAccess=caIssuers;URI:http://\(loopback):\(issuers.port)/a.cer,OCSP;URI:http://\(loopback):\(states.port)/",
            "crlDistributionPoints=URI:http://\(loopback):\(states.port)/a.crl",
        ].joined(separator: "\n")
        try certificates.issuer("root")
        try certificates.issuer("middle", issuer: "root")
        try certificates.server("incomplete", for: "page.example.com", issuer: "middle", links)
        try certificates.server("complete", for: "page.example.com", issuer: "root", links)
        // The server sends its own certificate alone.
        #expect(try await Self.ask(try LocalTLSServer(certificates, "incomplete"), certificates, trusting: "root") == .observed(.certificateNotTrusted))
        #expect(try await Self.ask(try LocalTLSServer(certificates, "complete"), certificates, trusting: "root") == Self.answered(200))
        try await Task.sleep(for: .seconds(2))
        #expect(issuers.connections == 0 && states.connections == 0)
    }

    @Test("an old version of TLS, and a server without it, are not an encrypted connection")
    func notEncrypted() async throws {
        let certificates = try TestCertificates()
        try certificates.issuer("root")
        try certificates.server("good", for: "page.example.com", issuer: "root")
        #expect(try await Self.ask(try LocalTLSServer(certificates, "good", kind: .old), certificates, trusting: "root") == .observed(.encryptionFailed))
        let plain = try LocalServer(["HTTP/1.1 400 x\r\n\r\n"], then: .wait)
        let run = Task { await WebsiteRequest.run(try WebsiteAddress("page.example.com:\(plain.port)"), at: try address(loopback)) }
        // It never sends the end of a header, so this server notes what came only
        // once it is left.
        while plain.bytesReceived == 0 { try await Task.sleep(for: .milliseconds(10)) }
        run.cancel()
        #expect(try await run.value == .interrupted)
        while plain.received.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!plain.received[0].isEmpty && !plain.received[0].contains("GET"))
    }

    // MARK: As a check

    private static func result(_ transport: FakeTransport, _ typed: String) async throws -> CheckObservation {
        await CheckRun.result(of: try CheckDefinition(kind: .website(WebsiteAddress(typed), expect: .success)), transport: transport, clock: ManualClock()).observation
    }

    /// Asks a server of this test for real, whatever address the check names.
    private struct RealRequest: CheckTransport {
        let base = FakeTransport()
        func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome { await base.connect(to: address, port: port) }
        func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { await base.query(question, resolver: resolver) }
        func lookUp(_ name: String) -> any HostLookup { base.lookUp(name) }
        func ask(for site: WebsiteAddress, at _: IPAddressLiteral) async -> AttemptOutcome {
            guard let host = IPAddressLiteral(rawValue: loopback) else { return .failed }
            return await WebsiteRequest.run(site, at: host)
        }
    }

    @Test("a server that takes the connection and then says nothing has failed at the check's own limit")
    func silentUntilTheLimit() async throws {
        let silent = try LocalServer(then: .wait), clock = ManualClock()
        let check = try CheckDefinition(kind: .website(WebsiteAddress("http://192.0.2.1:\(silent.port)"), expect: .successOrRedirect), timeout: .three)
        async let result = CheckRun.result(of: check, transport: RealRequest(), clock: clock)
        // The server's own wait for a request ends after 10 seconds, so this one is longer.
        let latest = ContinuousClock.now + .seconds(15)
        while silent.happened.isEmpty || clock.pendingSleepers == 0, ContinuousClock.now < latest { try await Task.sleep(for: .milliseconds(10)) }
        try #require(silent.happened == [.request] && clock.pendingSleepers > 0)
        clock.advance(by: .seconds(3))
        #expect(await result.observation == .timedOut)
        #expect(await result.verdict == .failed)
        #expect(await result.elapsed == .seconds(3))
        #expect(silent.connections == 1 && silent.received.count == 1)
    }

    @Test("a name's addresses are tried until one takes the connection, but none that no check may be sent to")
    func addresses() async throws {
        let transport = FakeTransport(answers: ["192.0.2.1": .refused, "192.0.2.2": .connected, "192.0.2.3": .connected])
        transport.lookup.set(["224.0.0.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"], .settled)
        #expect(try await Self.result(transport, "example.org") == .answered(status: 200, redirect: nil))
        #expect(transport.attemptCount == 2 && transport.lookup.timesFinished == 1)
        let refusing = FakeTransport(answers: ["192.0.2.1": .refused])
        #expect(try await Self.result(refusing, "192.0.2.1") == .refused(candidates: 1))
        #expect(refusing.lookup.timesFinished == 0)
    }
}
