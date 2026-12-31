import COpenVPN
import Darwin
import Foundation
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

    private func client(_ server: TestServer, code: String? = nil, _ change: (inout OpenVPNStart) throws -> Void = { _ in }) throws -> Client {
        try Client(keys, server) { start in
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

    @Test func aQuestionOfTheServerEnds() throws {
        let question = "CRV1:R,E:c3RhdGU=:" + Data("user.a".utf8).base64EncodedString() + ":Enter the code"
        let server = try TestServer(keys, signIn: { _ in .ask(question) })
        defer { server.stop() }
        let client = try client(server)
        defer { client.finish() }
        #expect(client.waitForEnd() == .challenge)
        #expect(server.desk?.requests == [Self.password])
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

    /// Whether the server still knows its token after it started over is its own
    /// matter. Neither the code nor the password goes out again.
    @Test func aTokenIsTheOnlyThingThatFollowsACode() throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1", "auth-gen-token 60"], signIn: { _ in .accept })
        defer { server.stop() }
        let client = try client(server, code: "123456")
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        server.restart()
        if !client.waitForSecondConnection() { #expect(client.waitForEnd() == .signInNeeded) }
        let requests = try #require(server.desk?.requests)
        #expect(requests.first == Self.withCode)
        #expect(requests.dropFirst().allSatisfy { $0.password.hasPrefix("SESS_ID") })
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
