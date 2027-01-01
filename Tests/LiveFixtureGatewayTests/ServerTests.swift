import Darwin
import Foundation
import LiveFixtureGateway
import OpenConnectRunnerTestSupport
import Testing

private func elapsedSeconds(since start: ContinuousClock.Instant) -> Double {
    let parts = start.duration(to: .now).components
    return Double(parts.seconds) + Double(parts.attoseconds) / 1e18
}

/// Logs in, opens the tunnel and returns the client holding it.
func openTunnel(_ harness: LiveHarness) throws -> LiveTestClient? {
    guard let token = try login(harness.port)?.sessionToken else { return nil }
    let client = try LiveTestClient(port: harness.port)
    try client.send(connectRequest(token: token))
    var head: [UInt8] = []
    while !head.suffix(4).elementsEqual(Array("\r\n\r\n".utf8)) {
        guard let byte = client.receive(max: 1), byte.count == 1 else { return nil }
        head += byte
    }
    guard HTTPResponse(head)?.status == 200 else { return nil }
    return client
}

@Suite("Live fixture: slot B login", .serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct LiveSlotBTests {
    /// The password round of slot B: the form, then the challenge form.
    static func challenge(_ harness: LiveHarness) throws -> (HTTPResponse, String)? {
        guard let form = try exchange(harness.port, post(initBody)), let cookie = form.loginCookie,
              let next = try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: cookie)),
              let challengeCookie = next.loginCookie else { return nil }
        return (next, challengeCookie)
    }

    @Test func theRightPasswordAlwaysLeadsToTheChallengeThenASession() throws {
        let harness = try LiveHarness(slot: .slotB)
        let (form, cookie) = try #require(try Self.challenge(harness))
        #expect(form.status == 200)
        #expect(form.sessionToken == nil)
        #expect(form.body.contains("<auth id=\"_challenge\">"))
        #expect(form.body.contains("name=\"code\""))
        #expect(!form.body.contains("name=\"password\""))
        let done = try #require(try exchange(harness.port, post(challengeBody(answer: "fixture-code"), cookie: cookie)))
        #expect(done.sessionToken != nil)
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted])
    }

    @Test func aSessionCookieBeginsWithAKnownWordAndIsRandomAfterIt() throws {
        let harness = try LiveHarness(slot: .slotB)
        var rest: Set<String> = []
        for _ in 0..<2 {
            let (_, cookie) = try #require(try Self.challenge(harness))
            let done = try #require(try exchange(harness.port, post(challengeBody(answer: "fixture-code"), cookie: cookie)))
            let token = try #require(done.sessionToken)
            #expect(token.hasPrefix("zeofixturecookie"))
            rest.insert(String(token.dropFirst("zeofixturecookie".count)))
        }
        #expect(rest.count == 2)
        #expect(rest.allSatisfy { $0.count == 32 && $0.allSatisfy(\.isHexDigit) })
        #expect(harness.stop() == .requested)
    }

    @Test func aWrongAnswerGetsTheFailureFormAndNoSession() throws {
        let harness = try LiveHarness(slot: .slotB)
        let (_, cookie) = try #require(try Self.challenge(harness))
        let refused = try #require(try exchange(harness.port, post(challengeBody(answer: "wrong-code"), cookie: cookie)))
        #expect(refused.sessionToken == nil)
        #expect(refused.body.contains("Login failed."))
        // The challenge cookie is spent: replaying the right answer starts over.
        let replay = try #require(try exchange(harness.port, post(challengeBody(answer: "fixture-code"), cookie: cookie)))
        #expect(replay.sessionToken == nil)
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginRefused])
    }

    @Test func theAnswerCannotBeSentInThePasswordRoundOrWithThePassword() throws {
        let harness = try LiveHarness(slot: .slotB)
        let form = try #require(try exchange(harness.port, post(initBody)))
        let early = try #require(try exchange(harness.port, post(challengeBody(answer: "fixture-code"), cookie: try #require(form.loginCookie))))
        #expect(early.sessionToken == nil)
        let (_, cookie) = try #require(try Self.challenge(harness))
        let both = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\"><auth><password>fixture-password</password><code>fixture-code</code></auth></config-auth>"
        let mixed = try #require(try exchange(harness.port, post(both, cookie: cookie)))
        #expect(mixed.sessionToken == nil)
        #expect(harness.stop() == .requested)
    }

    @Test func theLoginDeadlineCoversTheChallengeRound() throws {
        let clock = OffsetClock()
        var limits = testLimits()
        limits.loginMilliseconds = 1_000
        let harness = try LiveHarness(slot: .slotB, limits: limits, clock: clock)
        let (_, cookie) = try #require(try Self.challenge(harness))
        clock.advance(milliseconds: 1_001)
        let late = try #require(try exchange(harness.port, post(challengeBody(answer: "fixture-code"), cookie: cookie)))
        #expect(late.sessionToken == nil)
        #expect(late.body.contains("Login failed."))
        #expect(harness.stop() == .requested)
    }

    @Test func slotBPushesOnlyItsOwnDocumentationRoute() throws {
        let harness = try LiveHarness(slot: .slotB)
        let (_, cookie) = try #require(try Self.challenge(harness))
        let token = try #require(try exchange(harness.port, post(challengeBody(answer: "fixture-code"), cookie: cookie))?.sessionToken)
        let client = try LiveTestClient(port: harness.port)
        try client.send(connectRequest(token: token))
        var head: [UInt8] = []
        while !head.suffix(4).elementsEqual(Array("\r\n\r\n".utf8)) { head += try #require(client.receive(max: 1)) }
        let lines = try #require(HTTPResponse(head)).head.components(separatedBy: "\r\n")
        #expect(lines.contains("X-CSTP-Address: 198.51.100.10"))
        #expect(lines.filter { $0.hasPrefix("X-CSTP-Split-Include:") } == ["X-CSTP-Split-Include: 198.51.100.0/255.255.255.0"])
        #expect(!lines.contains { $0.hasPrefix("X-CSTP-DNS") || $0.contains("0.0.0.0") })
        #expect(client.send(LiveCSTPHeader.encode(.disconnect, length: 1) + [0xb0]) == 0)
        #expect(client.closedByServer())
        #expect(harness.stop() == .requested)
    }
}

@Suite("Live fixture: pushed DNS", .serialized, .offCooperativePool, .timeLimit(.minutes(2)))
struct LiveSlotDNSTests {
    @Test func slotAWithPushDNSSendsItsServerAndSplitDomain() throws {
        let harness = try LiveHarness(slot: LiveSlotConfiguration.slotA.pushingDNS())
        let form = try #require(try exchange(harness.port, post(initBody)))
        let cookie = try #require(form.loginCookie)
        let complete = try #require(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: cookie)))
        let token = try #require(complete.sessionToken)
        let client = try LiveTestClient(port: harness.port)
        try client.send(connectRequest(token: token))
        var head: [UInt8] = []
        while !head.suffix(4).elementsEqual(Array("\r\n\r\n".utf8)) { head += try #require(client.receive(max: 1)) }
        let lines = try #require(HTTPResponse(head)).head.components(separatedBy: "\r\n")
        #expect(lines.filter { $0.hasPrefix("X-CSTP-DNS") } == ["X-CSTP-DNS: 192.0.2.53"])
        #expect(lines.filter { $0.hasPrefix("X-CSTP-Split-DNS") } == ["X-CSTP-Split-DNS: a.fixture.test"])
        #expect(lines.filter { $0.hasPrefix("X-CSTP-Split-Include:") } == ["X-CSTP-Split-Include: 192.0.2.0/255.255.255.0"])
        #expect(!lines.contains { $0.hasPrefix("X-CSTP-Default-Domain") })
        #expect(client.send(LiveCSTPHeader.encode(.disconnect, length: 1) + [0xb0]) == 0)
        #expect(harness.stop() == .requested)
    }

    @Test func eachPushedServerLiesInItsSlotsSplitAndAvoidsTheSlotAddress() {
        for slot in LiveGatewayMain.slots {
            let dns = try? #require(slot.pushingDNS().dns)
            #expect(dns?.server.hasPrefix(String(slot.address.split(separator: ".").prefix(3).joined(separator: ".")) + ".") == true)
            #expect(dns?.server != slot.address && dns?.domain.hasSuffix(".test") == true)
            #expect(slot.dns == nil)
        }
    }

    @Test func aReadyLineWithDNSNamesTheServerAndDomain() {
        let pin = "pin-sha256:" + String(repeating: "A", count: 43) + "="
        let dns = LiveSlotConfiguration.pushedDNS["B"]
        #expect(LiveGatewayOutput.readyLine(slot: "B", port: 18444, pin: pin, dns: dns)
            == "{\"dnsDomains\":[\"b.fixture.test\"],\"dnsServers\":[\"198.51.100.53\"],\"event\":\"ready\",\"pin\":\"\(pin)\",\"port\":18444,\"slot\":\"B\"}")
        #expect(LiveGatewayOutput.readyLine(slot: "B", port: 18444, pin: pin)
            == "{\"event\":\"ready\",\"pin\":\"\(pin)\",\"port\":18444,\"slot\":\"B\"}")
    }
}

@Suite("Live fixture: slot A server", .serialized, .offCooperativePool, .timeLimit(.minutes(2)))
struct LiveSlotServerTests {
    @Test func slotALogsInAndHoldsTheTunnelThroughDPD() throws {
        let harness = try LiveHarness()
        let form = try #require(try exchange(harness.port, post(initBody)))
        #expect(form.status == 200)
        #expect(form.body.contains("name=\"password\""))
        let cookie = try #require(form.loginCookie)
        let complete = try #require(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: cookie)))
        let token = try #require(complete.sessionToken)
        #expect(token.hasPrefix("zeofixturecookie") && token.count == 48)

        let client = try LiveTestClient(port: harness.port)
        #expect(client.peerPin == harness.server.pin)
        try client.send(connectRequest(token: token))
        var head: [UInt8] = []
        while !head.suffix(4).elementsEqual(Array("\r\n\r\n".utf8)) {
            head += try #require(client.receive(max: 1))
        }
        let response = try #require(HTTPResponse(head))
        #expect(response.status == 200)
        let lines = response.head.components(separatedBy: "\r\n")
        #expect(lines.contains("X-CSTP-Address: 192.0.2.10"))
        #expect(lines.contains("X-CSTP-Netmask: 255.255.255.0"))
        #expect(lines.contains("X-CSTP-Split-Include: 192.0.2.0/255.255.255.0"))
        #expect(lines.filter { $0.hasPrefix("X-CSTP-Split-Include:") }.count == 1)
        #expect(!response.head.contains("X-CSTP-DNS"))
        #expect(!response.head.contains("0.0.0.0"))
        for _ in 0..<3 {
            #expect(client.send(LiveCSTPHeader.encode(.dpdRequest)) == 0)
            #expect(client.receive(exactly: 8) == LiveCSTPHeader.encode(.dpdResponse))
        }
        #expect(client.send(LiveCSTPHeader.encode(.keepalive)) == 0)
        #expect(client.send(LiveCSTPHeader.encode(.data, length: 100) + [UInt8](repeating: 0x45, count: 100)) == 0)
        #expect(client.send(LiveCSTPHeader.encode(.dpdRequest)) == 0)
        #expect(client.receive(exactly: 8) == LiveCSTPHeader.encode(.dpdResponse))
        #expect(client.send(LiveCSTPHeader.encode(.disconnect, length: 1) + [0xb0]) == 0)
        #expect(client.closedByServer())
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted, .tunnelOpen, .tunnelClosed])
    }

    @Test func aWrongPasswordGetsTheFailureFormAndNoSession() throws {
        let harness = try LiveHarness()
        let refused = try #require(try login(harness.port, password: "wrong-password"))
        #expect(refused.status == 200)
        #expect(refused.body.contains("Login failed."))
        #expect(refused.sessionToken == nil)
        let rejected = try #require(try exchange(harness.port, connectRequest(token: String(repeating: "0", count: 32))))
        #expect(rejected.status == 401)
        let wrongUser = try #require(try login(harness.port, username: "someone-else"))
        #expect(wrongUser.sessionToken == nil)
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginRefused, .loginRefused])
    }

    @Test func anAuthReplyWithoutALiveLoginStartsANewLogin() throws {
        let harness = try LiveHarness()
        let reply = try #require(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"))))
        #expect(reply.sessionToken == nil)
        #expect(reply.loginCookie != nil)
        let forged = try #require(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: "webvpnlogin=forged")))
        #expect(forged.sessionToken == nil)
        // A login cookie is single use.
        let form = try #require(try exchange(harness.port, post(initBody)))
        let cookie = try #require(form.loginCookie)
        #expect(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: cookie))?.sessionToken != nil)
        #expect(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: cookie))?.sessionToken == nil)
        #expect(harness.stop() == .requested)
    }

    @Test func aDocumentTypeDeclarationIsRefused() throws {
        let harness = try LiveHarness()
        let body = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e \"v\">]><config-auth type=\"init\"/>"
        #expect(try exchange(harness.port, post(body))?.status == 400)
        #expect(harness.stop() == .requested)
    }

    @Test(arguments: [
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><config-auth type=\"init\"/>",
        "<?xml version=\"1.0\"?><?xml-stylesheet href=\"x\"?><config-auth type=\"init\"/>",
    ])
    func anyEncodingButUTF8IsRefused(_ body: String) throws {
        let harness = try LiveHarness()
        #expect(try exchange(harness.port, post(body))?.status == 400)
        #expect(harness.stop() == .requested)
    }

    @Test func aUTF8ByteOrderMarkStillGetsTheForm() throws {
        let harness = try LiveHarness()
        let form = try #require(try exchange(harness.port, post("\u{FEFF}" + initBody)))
        #expect(form.status == 200)
        #expect(form.loginCookie != nil)
        #expect(harness.stop() == .requested)
    }

    @Test func aSecondConcurrentClientIsClosedAtOnce() throws {
        let harness = try LiveHarness()
        let holder = try LiveTestClient(port: harness.port)
        let start = ContinuousClock.now
        #expect(try tcpClosedByServer(port: harness.port, timeout: 2_000))
        #expect(elapsedSeconds(since: start) < 2)
        // The holder is still served afterwards.
        try holder.send(post(initBody))
        let form = try #require(holder.receiveUntilClosed().flatMap(HTTPResponse.init))
        #expect(form.status == 200)
        #expect(harness.server.attempts == 2)
        #expect(harness.stop() == .requested)
    }

    @Test func theRequestByteCapIsExactOnTheWire() throws {
        let harness = try LiveHarness()
        let fill = { (size: Int) -> String in
            let prefix = "POST / HTTP/1.1\r\nHost: localhost\r\nX-Fill: "
            let suffix = "\r\nContent-Length: 0\r\n\r\n"
            return prefix + String(repeating: "a", count: size - prefix.utf8.count - suffix.utf8.count) + suffix
        }
        let atCap = try LiveTestClient(port: harness.port)
        try atCap.send(fill(32_768))
        #expect(atCap.receiveUntilClosed().flatMap(HTTPResponse.init)?.status == 200)
        let overCap = try LiveTestClient(port: harness.port)
        try overCap.send(fill(32_769))
        #expect(overCap.receiveUntilClosed() == [])
        #expect(harness.stop() == .requested)
    }

    @Test(arguments: [
        "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\nHost: localhost\n\n",
        "GET / HTTP/1.1\r\n" + (0..<65).map { "X-\($0): v\r\n" }.joined() + "\r\n",
    ])
    func malformedFramingClosesTheConnectionWithoutAReply(_ request: String) throws {
        let harness = try LiveHarness()
        let client = try LiveTestClient(port: harness.port)
        try client.send(request)
        #expect(client.receiveUntilClosed() == [])
        #expect(harness.stop() == .requested)
        #expect(harness.log.events.isEmpty)
    }

    @Test func aClientSendingOneBytePerReadNeverExtendsTheRequestDeadline() throws {
        var limits = testLimits()
        limits.requestMilliseconds = 1_000
        let harness = try LiveHarness(limits: limits)
        let client = try LiveTestClient(port: harness.port)
        let request = Array("POST / HTTP/1.1\r\nX-Slow: ".utf8) + [UInt8](repeating: UInt8(ascii: "a"), count: 200)
        let start = ContinuousClock.now
        var closed = false
        for byte in request {
            if client.send([byte]) != 0 { closed = true; break }
            if client.closedByServer(timeout: 100) { closed = true; break }
            if elapsedSeconds(since: start) > 4 { break }
        }
        let elapsed = elapsedSeconds(since: start)
        #expect(closed)
        #expect(elapsed >= 0.8)
        #expect(elapsed < 2.5)
        #expect(harness.stop() == .requested)
    }

    @Test func aSilentConnectionIsClosedAtTheHandshakeDeadline() throws {
        var limits = testLimits()
        limits.handshakeMilliseconds = 500
        let harness = try LiveHarness(limits: limits)
        let start = ContinuousClock.now
        #expect(try tcpClosedByServer(port: harness.port, timeout: 3_000))
        let elapsed = elapsedSeconds(since: start)
        #expect(elapsed >= 0.4)
        #expect(elapsed < 2)
        #expect(try tcpClosedByServer(port: harness.port, sending: Array("not TLS\r\n\r\n".utf8), timeout: 3_000))
        #expect(harness.stop() == .requested)
    }

    @Test func failedAttemptsCountAgainstTheLimitWhichEndsTheSlot() throws {
        var limits = testLimits()
        limits.attemptsPerSlot = 4
        limits.handshakeMilliseconds = 300
        let harness = try LiveHarness(limits: limits)
        // A wrong password (two connections), a malformed request, a timeout.
        #expect(try login(harness.port, password: "wrong-password")?.sessionToken == nil)
        let malformed = try LiveTestClient(port: harness.port)
        try malformed.send("POST / HTTP/1.1\nbad\n\n")
        #expect(malformed.receiveUntilClosed() == [])
        #expect(try tcpClosedByServer(port: harness.port, timeout: 3_000))
        #expect(harness.waitForEnd() == .attemptLimit)
        #expect(harness.log.events == [.loginRefused, .attemptLimit])
        #expect(live_gateway_tcp_connect(harness.port, 1_000) == -ECONNREFUSED)
    }

    @Test func theAttemptLimitHoldsWhileAClientIsServed() throws {
        var limits = testLimits()
        limits.attemptsPerSlot = 4
        let harness = try LiveHarness(limits: limits)
        let holder = try LiveTestClient(port: harness.port)
        // Competing connections while the holder is served: three fit the
        // budget, then the slot stops listening and the rest are never accepted.
        var competitors: [Int32] = []
        defer { competitors.forEach { close($0) } }
        for _ in 0..<10 {
            let descriptor = live_gateway_tcp_connect(harness.port, 300)
            if descriptor >= 0 { competitors.append(descriptor) }
            usleep(20_000)
        }
        #expect(eventually(seconds: 5) { harness.server.attempts == 4 })
        usleep(300_000)
        #expect(harness.server.attempts == 4)
        #expect(live_gateway_tcp_connect(harness.port, 1_000) == -ECONNREFUSED)
        // The holder is still served, then the slot ends at the limit.
        try holder.send(post(initBody))
        #expect(holder.receiveUntilClosed().flatMap(HTTPResponse.init)?.status == 200)
        #expect(harness.waitForEnd() == .attemptLimit)
        #expect(harness.server.attempts == 4)
    }

    @Test func aStopWithAClientAndCompetingConnectionsEndsPromptly() throws {
        let harness = try LiveHarness()
        let holder = try LiveTestClient(port: harness.port)
        var competitors: [Int32] = []
        defer { competitors.forEach { close($0) } }
        // One competitor at a time, each accepted before the next, so a
        // loaded host never meets a full listen queue. Setup is bounded.
        try #require(eventually(seconds: 5) { harness.server.attempts == 1 }, "the holder was not accepted")
        for index in 1...10 {
            let descriptor = live_gateway_tcp_connect(harness.port, 2_000)
            try #require(descriptor >= 0, "competitor \(index) did not connect: errno \(-descriptor)")
            competitors.append(descriptor)
            try #require(eventually(seconds: 5) { harness.server.attempts == index + 1 }, "competitor \(index) was not accepted")
        }
        let start = ContinuousClock.now
        #expect(harness.stop() == .requested)
        #expect(elapsedSeconds(since: start) < 2)
        #expect(holder.closedByServer(timeout: 2_000))
        #expect(harness.server.attempts == 11)
    }

    @Test(arguments: [
        LiveCSTPHeader.encode(.data, length: 1_025),
        [UInt8(ascii: "X"), UInt8(ascii: "T"), UInt8(ascii: "F"), 1, 0, 0, 7, 0],
        [UInt8(ascii: "S"), UInt8(ascii: "T"), UInt8(ascii: "F"), 1, 0, 0, 9, 0],
    ])
    func anOversizedOrMalformedFrameClosesTheSessionBeforeItsPayload(_ header: [UInt8]) throws {
        let harness = try LiveHarness()
        let client = try #require(try openTunnel(harness))
        let start = ContinuousClock.now
        // No payload follows: a server that read one would wait for the frame deadline.
        #expect(client.send(header) == 0)
        #expect(client.closedByServer(timeout: 2_000))
        #expect(elapsedSeconds(since: start) < 2)
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted, .tunnelOpen, .tunnelClosed])
    }

    @Test func theLoginDeadlineCoversEveryFormRound() throws {
        let clock = OffsetClock()
        let harness = try LiveHarness(clock: clock)
        let form = try #require(try exchange(harness.port, post(initBody)))
        let cookie = try #require(form.loginCookie)
        clock.advance(milliseconds: 60_001)
        let late = try #require(try exchange(harness.port, post(replyBody(username: "fixture-user", password: "fixture-password"), cookie: cookie)))
        #expect(late.sessionToken == nil)
        #expect(late.body.contains("Login failed."))
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginRefused])
    }

    @Test func theRunLifetimeEndsTheFixture() throws {
        let clock = OffsetClock()
        let harness = try LiveHarness(clock: clock)
        let holder = try LiveTestClient(port: harness.port)
        clock.advance(milliseconds: LiveGatewayLimits.production.lifetimeMilliseconds + 1)
        #expect(harness.waitForEnd(seconds: 5) == .lifetime)
        #expect(holder.closedByServer(timeout: 2_000))
        #expect(live_gateway_tcp_connect(harness.port, 1_000) == -ECONNREFUSED)
    }

    @Test func aStopRequestEndsTheRunAndReleasesTheClient() throws {
        let harness = try LiveHarness()
        let holder = try #require(try openTunnel(harness))
        let start = ContinuousClock.now
        #expect(harness.stop() == .requested)
        #expect(elapsedSeconds(since: start) < 2)
        #expect(holder.closedByServer(timeout: 2_000))
    }

    @Test func endOfInputStopsTheRun() throws {
        var ends: [Int32] = [-1, -1]
        #expect(pipe(&ends) == 0)
        defer { close(ends[0]) }
        let harness = try LiveHarness(input: ends[0])
        #expect(write(ends[1], "ignored", 7) == 7)
        #expect(harness.waitForEnd(seconds: 0.5) == nil)
        close(ends[1])
        #expect(harness.waitForEnd(seconds: 5) == .endOfInput)
    }

    @Test func outputNeverContainsRequestText() throws {
        let harness = try LiveHarness()
        let marker = "marker-7f3a1c"
        _ = try login(harness.port, username: marker, password: marker)
        _ = try exchange(harness.port, "GET /\(marker) HTTP/1.1\r\nX-Note: \(marker)\r\n\r\n")
        _ = try login(harness.port)
        #expect(harness.stop() == .requested)
        let lines = harness.log.rendered + [LiveGatewayOutput.readyLine(slot: "A", port: harness.port, pin: harness.server.pin),
                                            LiveGatewayOutput.stoppedLine(.requested)]
        #expect(!lines.isEmpty)
        #expect(lines.allSatisfy { !$0.contains(marker) && !$0.contains("fixture-password") })
        #expect(harness.log.events == [.loginRefused, .loginAccepted])
    }
}

/// Review round 2: a retryable accept failure while refusing returns to the
/// wait, so the deadline and the stop signal are checked before each retry.
/// Serialized: the injection seam is process-wide (scoped by port).
@Suite(.serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct RefusalAcceptErrorTests {
    @Test(arguments: [EINTR, ECONNABORTED])
    func retryableErrorsAreRetriedAndCountedOnce(_ error: Int32) throws {
        let harness = try LiveHarness()
        defer { live_gateway_test_inject_accept_errors(0, 0, 0) }
        let holder = try LiveTestClient(port: harness.port)
        live_gateway_test_inject_accept_errors(harness.port, error, 5)
        #expect(try tcpClosedByServer(port: harness.port, timeout: 3_000))
        #expect(live_gateway_test_injected_accept_errors_left() == 0)
        // Counted when the native wait returns, at the end of its poll slice.
        #expect(eventually(seconds: 2) { harness.server.attempts == 2 })
        usleep(300_000)
        #expect(harness.server.attempts == 2)
        try holder.send(post(initBody))
        #expect(holder.receiveUntilClosed().flatMap(HTTPResponse.init)?.status == 200)
        #expect(harness.stop() == .requested)
    }

    @Test func aStopIsHonouredWhileAcceptKeepsFailing() throws {
        let harness = try LiveHarness()
        defer { live_gateway_test_inject_accept_errors(0, 0, 0) }
        let holder = try LiveTestClient(port: harness.port)
        live_gateway_test_inject_accept_errors(harness.port, EINTR, .max)
        let competitor = live_gateway_tcp_connect(harness.port, 1_000)
        defer { if competitor >= 0 { close(competitor) } }
        #expect(competitor >= 0)
        usleep(200_000)
        let start = ContinuousClock.now
        #expect(harness.stop() == .requested)
        #expect(elapsedSeconds(since: start) < 2)
        #expect(holder.closedByServer(timeout: 2_000))
        #expect(harness.server.attempts == 1)
    }

    @Test func theDeadlineIsHonouredWhileAcceptKeepsFailing() throws {
        var limits = testLimits()
        limits.firstByteMilliseconds = 500
        let harness = try LiveHarness(limits: limits)
        defer { live_gateway_test_inject_accept_errors(0, 0, 0) }
        let holder = try LiveTestClient(port: harness.port)
        let start = ContinuousClock.now
        live_gateway_test_inject_accept_errors(harness.port, ECONNABORTED, .max)
        let competitor = live_gateway_tcp_connect(harness.port, 1_000)
        defer { if competitor >= 0 { close(competitor) } }
        #expect(competitor >= 0)
        #expect(holder.closedByServer(timeout: 3_000))
        #expect(elapsedSeconds(since: start) < 2)
        live_gateway_test_inject_accept_errors(0, 0, 0)
        #expect(harness.stop() == .requested)
    }
}
