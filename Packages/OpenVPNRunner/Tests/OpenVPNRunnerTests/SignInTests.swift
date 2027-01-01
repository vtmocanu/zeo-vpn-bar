import COpenVPN
import Darwin
import Foundation
import os
import Testing
import VPNCore
@testable import OpenVPNRunnerCore

/// The sign-in against a real server, which records what it receives.
@Suite("Password, code and passphrase", .serialized, .enabled(if: TestServer.program != nil, "needs TestServer/build.sh"),
       .timeLimit(.minutes(2)))
final class SignInTests {
    private static let sharedKeys = Result { try TestKeys() }
    private let keys: TestKeys

    init() throws { keys = try Self.sharedKeys.get() }

    private static let password = SignInDesk.Request(username: "user.a", password: "first password")
    /// How the library sends a password with a code.
    private static let withCode = SignInDesk.Request(
        username: "user.a",
        password: "SCRV1:" + Data("first password".utf8).base64EncodedString() + ":" + Data("123456".utf8).base64EncodedString())

    private func client(_ server: TestServer, code: String? = nil, tcp: Bool = false, _ change: (inout OpenVPNStart) throws -> Void = { _ in }) throws -> Client {
        try Client(keys, server, tcp: tcp) { start in
            start.username = "user.a"
            start.password = SecretBytes(copying: Array("first password".utf8))
            if let code { start.code = SecretBytes(copying: Array(code.utf8)) }
            try change(&start)
        }
    }

    @Test(arguments: [false, true])
    func thePasswordArrivesOnceWithOrWithoutACode(hasCode: Bool) throws {
        let server = try TestServer(keys, signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: hasCode ? "123456" : nil)
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        #expect(server.desk?.requests == [hasCode ? Self.withCode : Self.password])
    }

    /// One try: no other password, no repeat.
    @Test(arguments: [false, true])
    func aRejectedSignInEnds(hasCode: Bool) throws {
        let server = try TestServer(keys, signIn: { _ in .refuse })
        defer { server.stop() }
        let client = try client(server, code: hasCode ? "123456" : nil)
        defer { client.finish() }
        #expect(client.waitForEnd() == .signInRejected)
        #expect(server.desk?.requests.count == 1)
    }

    /// The first run ends with the question. The second one answers it, once and
    /// without the password, also when the server starts over.
    @Test func aQuestionOfTheServerIsAnsweredOnce() throws {
        let question = "CRV1:R,E:c3RhdGU=:" + Data("user.a".utf8).base64EncodedString() + ":Enter the code"
        let server = try TestServer(keys, options: ["explicit-exit-notify 1"], signIn: { request in
            request.password.hasPrefix("CRV1::") ? .accept : .ask(question)
        })
        defer { server.stop() }
        let first = try client(server)
        defer { first.finish() }
        #expect(first.waitForEnd() == .challenge)
        #expect(server.desk?.requests == [Self.password])
        let asked = switch first.connection.takeQuestion() {
        case .none: ""
        case .some(let cookie): cookie.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        }
        #expect(asked == question)

        let second = try client(server, code: "654321") {
            $0.password = nil
            $0.question = SecretBytes(copying: Array(asked.utf8))
        }
        defer { second.finish() }
        #expect(second.waitForConnection() != nil)
        let requests = [Self.password, SignInDesk.Request(username: "user.a", password: "CRV1::c3RhdGU=::654321")]
        #expect(server.desk?.requests == requests)
        server.restart()
        #expect(second.waitForEnd() == .signInNeeded)
        #expect(server.desk?.requests == requests)
    }

    /// The server starts over and has given no token, so the library would send
    /// the code again.
    @Test func aReconnectWithoutATokenDoesNotSendTheCodeAgain() throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        server.restart()
        #expect(client.waitForEnd() == .signInNeeded)
        #expect(server.desk?.requests == [Self.withCode])
    }

    /// The renewal of the keys inside a running connection asks as well.
    @Test func aRenewalOfTheKeysWithoutATokenDoesNotSendTheCodeAgain() throws {
        let server = try TestServer(keys, options: ["reneg-sec 5"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        #expect(client.waitForEnd() == .signInNeeded)
        #expect(server.desk?.requests == [Self.withCode])
    }

    /// A long session: the token stands for the code at each renewal, inside the
    /// same connection.
    @Test func aTokenRenewsTheKeysWithoutTheCode() throws {
        let server = try TestServer(keys, options: ["reneg-sec 5", "auth-gen-token 0 external-auth"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        let deadline = ContinuousClock.now + .seconds(40)
        while let desk = server.desk, desk.requests.count < 4, ContinuousClock.now < deadline { usleep(50_000) }
        let requests = try #require(server.desk?.requests)
        #expect(requests.first == Self.withCode)
        #expect(requests.count >= 4 && requests.dropFirst().allSatisfy { $0.password.hasPrefix("SESS_ID") })
        #expect(client.isStillInItsFirstConnection)
    }

    /// The network was gone: the token is the sign-in of the new connection.
    @Test func aTokenReconnectsWithoutTheCode() throws {
        let server = try TestServer(
            keys, oneClient: true, options: ["keepalive 1 3", "auth-gen-token 0 external-auth"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        // Whatever comes from here on belongs to the network that is gone.
        try #require(client.isStillInItsFirstConnection)
        try #require(server.desk?.requests == [Self.withCode])
        server.freeze()
        #expect(client.waitForReconnecting())
        server.thaw()
        #expect(client.waitForSecondConnection())
        let later = try #require(server.desk?.requests.dropFirst())
        #expect(!later.isEmpty && later.allSatisfy { $0.password.hasPrefix("SESS_ID") })
    }

    /// A server that says that it starts over takes its token back with that.
    @Test func anAnnouncedRestartNeedsANewSignIn() throws {
        let server = try TestServer(
            keys, options: ["explicit-exit-notify 1", "persist-key", "auth-gen-token 0 external-auth"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        server.restart()
        #expect(client.waitForEnd() == .signInNeeded)
        #expect(server.desk?.requests == [Self.withCode])
    }

    /// The helper is slow to read, and the server ends the connection meanwhile.
    /// The library then stops by itself while a clock tick is due already.
    @Test func anEndAfterASlowReportIsTheEndOfTheRun() throws {
        let server = try TestServer(keys, signIn: { _ in .accept })
        defer { server.stop() }
        let desk = try #require(server.desk)
        for _ in 0..<5 {
            let isEnded = OSAllocatedUnfairLock(initialState: false)
            let client = try Client(keys, server) {
                $0.username = "user.a"
                $0.password = SecretBytes(copying: Array("first password".utf8))
            } during: { event in
                guard event == .connected else { return }
                let done = desk.endTheClient()
                isEnded.withLock { $0 = done }
                usleep(500_000)
            }
            defer { client.finish() }
            #expect(client.waitForEnd() == .endedByServer)
            #expect(isEnded.withLock { $0 }, "the server did not say that it ended the connection")
        }
    }

    /// The server gives a token, takes it at one renewal of the keys and refuses
    /// it at the next. Neither the code nor the password goes out again.
    @Test func aRefusedTokenDoesNotBringTheCodeOrThePasswordBack() throws {
        let tokens = Counter()
        let server = try TestServer(keys, options: ["reneg-sec 5", "auth-gen-token 0 external-auth"], signIn: { request in
            request.password.hasPrefix("SESS_ID") && tokens.next() > 1 ? .refuse : .accept
        })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        #expect(client.waitForEnd() == .signInNeeded)
        let requests = try #require(server.desk?.requests)
        #expect(requests.first == Self.withCode)
        #expect(requests.count == 3 && requests.dropFirst().allSatisfy { $0.password.hasPrefix("SESS_ID") })
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        func next() -> Int { lock.withLock { count += 1; return count } }
    }

    /// The server never answers the first sign-in, and the connection starts
    /// over before there was a tunnel.
    @Test func aRetryBeforeTheFirstConnectionDoesNotSendTheCodeAgain() throws {
        // Over TCP the client sees the restart at the closed connection. Over
        // UDP it does not at this stage, and its time would end first.
        let server = try TestServer(keys, tcp: true, signIn: { _ in .wait })
        defer { server.stop() }
        let client = try client(server, code: "123456", tcp: true) { $0.connectTimeoutSeconds = 30 }
        defer { client.finish() }
        let deadline = ContinuousClock.now + .seconds(20)
        while server.desk?.requests.isEmpty == true, ContinuousClock.now < deadline { usleep(20_000) }
        server.restart()
        // The library says so only in a second negotiation, when it would have
        // to send the sign-in. The server's log has both.
        #expect(client.waitForEnd() == .signInNeeded)
        #expect(server.logText.components(separatedBy: "TLS: Initial packet from").count - 1 == 2)
        #expect(server.desk?.requests == [Self.withCode])
    }

    /// The server answers the reconnect and then leaves it unfinished. That is a
    /// lost server, not a fault of the settings.
    @Test func aReconnectThatIsNotFinishedInTimeIsALostServer() throws {
        let signIns = Counter()
        let server = try TestServer(keys, options: ["explicit-exit-notify 1"], signIn: { _ in signIns.next() == 1 ? .accept : .wait })
        defer { server.stop() }
        let client = try client(server) { $0.reconnectTimeoutSeconds = 8 }
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        server.restart()
        #expect(client.waitForEnd() == .noAnswer)
        // It got as far as the sign-in.
        #expect(server.desk?.requests == [Self.password, Self.password])
    }

    /// Without a code, the same password is the sign-in of a reconnect, unless
    /// the file wants it forgotten.
    @Test(arguments: [false, true])
    func aPasswordAloneCanReconnect(forgets: Bool) throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server) { $0.forgetsPassword = forgets }
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        server.restart()
        if forgets { #expect(client.waitForEnd() == .signInNeeded) } else { #expect(client.waitForSecondConnection()) }
        #expect(server.desk?.requests == Array(repeating: Self.password, count: forgets ? 1 : 2))
    }

    @Test(arguments: [TestKeys.passphrase, "another passphrase"])
    func aLockedKeyNeedsItsPassphrase(passphrase: String) throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let client = try Client(keys, server) { start in
            start.clientKey = SecretBytes(copying: try keys.bytes("locked-client.key"))
            start.clientKeyPassphrase = SecretBytes(copying: Array(passphrase.utf8))
        }
        defer { client.finish() }
        if passphrase == TestKeys.passphrase {
            #expect(client.waitForConnection() != nil)
        } else {
            #expect(client.waitForEnd() == .keyPassphrase)
        }
    }
}
