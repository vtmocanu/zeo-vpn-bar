import Darwin
import Foundation
import OpenVPNRecordCoding
import os
import PrivilegedIPC
import Testing
import VPNCore
@testable import OpenVPNChannel

/// The app's half and the runner's half over a real pair of sockets. Every wait
/// has a thread of its own.
@Suite(.offCooperativePool) struct OpenVPNChannelTests {
    /// The app's end and the runner's end.
    private final class Pair: Sendable {
        let app: Int32
        let runner: Int32

        init() throws {
            var ends: [Int32] = [-1, -1]
            try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
            (app, runner) = (ends[0], ends[1])
        }

        deinit {
            close(app)
            close(runner)
        }

        func hangUp(_ end: Int32) { shutdown(end, SHUT_RDWR) }

        func write(_ bytes: [UInt8], to end: Int32) { #expect(Darwin.send(end, bytes, bytes.count, 0) == bytes.count) }

        /// Whatever has arrived by now, without waiting.
        func waiting(at end: Int32) -> Int {
            var count: Int32 = 0
            return ioctl(end, 0x4004_667F, &count) == 0 ? Int(count) : -1
        }
    }

    private static let certificate = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    private let lease = LeaseID(), attempt = AttemptID()

    private func greeting(_ byte: UInt8 = 7, lease other: LeaseID? = nil, attempt second: AttemptID? = nil) throws -> OpenVPNGreeting {
        try #require(OpenVPNGreeting(lease: other ?? lease, attempt: second ?? attempt, number: Array(repeating: byte, count: 32)))
    }

    private func record(
        authority: String = certificate, _ change: (inout OpenVPNSettings) -> Void = { _ in }, locked: Bool = false
    ) throws -> OpenVPNRecord {
        var settings = OpenVPNSettings(
            servers: try ["a.example.com", "b.example.com"].map { .init(endpoint: try VPNEndpoint(host: $0, port: 1_194), transport: .udp) },
            trust: .authority(authority, mark: .extendedKeyUsage, name: nil))
        settings.clientCertificate = Self.certificate
        settings.controlKeyKind = .tlsCrypt
        change(&settings)
        return OpenVPNRecord(importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: locked)
    }

    private func secret(_ text: String) -> SecretBytes { SecretBytes(copying: Array(text.utf8)) }

    private func message(_ record: OpenVPNRecord, key: String = "client key", control: String = "control key") throws -> OpenVPNStartMessage {
        try OpenVPNStartMessage(record, server: record.settings.servers[1], clientKey: secret(key), controlKey: secret(control))
    }

    private var soon: ContinuousClock.Instant { .now + .seconds(20) }

    private func failure(_ body: @Sendable () throws -> Void) async -> OpenVPNChannelError? {
        do { try body() } catch { return error as? OpenVPNChannelError }
        return nil
    }

    // MARK: The normal way

    @Test func theStartArrivesWithOneServerAndBothKeys() async throws {
        let pair = try Pair()
        let record = try record()
        async let sent = failure {
            try OpenVPNChannel.start(message(record), on: pair.app, expecting: greeting(), until: soon, isCurrent: { true })
        }
        try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
        let received = try OpenVPNChannel.receiveStart(from: pair.runner, until: soon)
        #expect(await sent == nil)
        var expected = record.settings
        expected.servers = [record.settings.servers[1]]
        #expect(received.record.settings == expected)
        let keys = [received.clientKey.text(), received.controlKey.text()]
        #expect(keys == ["client key", "control key"])
        #expect(pair.waiting(at: pair.runner) == 0)

        // The channel stays open until the app lets go.
        async let end = failure { try OpenVPNChannel.waitForEnd(of: pair.runner) }
        pair.hangUp(pair.app)
        #expect(await end == nil)
    }

    /// Nothing said means that they are used.
    @Test(arguments: [nil, true, false] as [Bool?])
    func theUseOfTheServersRoutesArrives(isOn: Bool?) async throws {
        let pair = try Pair()
        let record = try record()
        async let sent = failure {
            let server = record.settings.servers[0]
            let message = if let isOn {
                try OpenVPNStartMessage(
                    record, server: server, clientKey: secret("key"), controlKey: secret("key"), usesServerRoutes: isOn)
            } else { try OpenVPNStartMessage(record, server: server, clientKey: secret("key"), controlKey: secret("key")) }
            try OpenVPNChannel.start(message, on: pair.app, expecting: greeting(), until: soon, isCurrent: { true })
        }
        try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
        let uses = try OpenVPNChannel.receiveStart(from: pair.runner, until: soon).usesServerRoutes
        #expect(await sent == nil)
        #expect(uses == (isOn ?? true))
    }

    /// Two servers with the same authority: a start for the one is no start for
    /// the other, and neither is one with another check of the server.
    @Test func aStartIsForItsServerAndItsTrustOnly() throws {
        let record = try record()
        let first = record.settings.servers[0].endpoint, second = record.settings.servers[1].endpoint
        let digest = try #require(OpenVPNTrustDigest(record.settings.trust))
        let otherTrust = try #require(OpenVPNTrustDigest(.fingerprints([Array(repeating: "0A", count: 32).joined(separator: ":")], mark: nil)))
        let otherPort = try VPNEndpoint(host: second.host, port: 1_195)
        let message = try message(record)
        let right = message.isFor(second, transport: .udp, trustDigest: digest)
        let wrong = [
            message.isFor(first, transport: .udp, trustDigest: digest), message.isFor(otherPort, transport: .udp, trustDigest: digest),
            message.isFor(second, transport: .tcp, trustDigest: digest), message.isFor(second, transport: .udp, trustDigest: otherTrust),
        ]
        #expect(right && !wrong.contains(true))
    }

    /// Larger than the socket's own buffer, so both sides have to take turns.
    @Test func theLargestStartFitsAndOneByteMoreDoesNot() async throws {
        let pair = try Pair()
        let half = String(repeating: "k", count: OpenVPNStartMessage.maximumKeyBytes / 2)
        let record = try record(authority: String(repeating: Self.certificate, count: 480))
        async let sent = failure {
            try OpenVPNChannel.start(
                message(record, key: half, control: half), on: pair.app, expecting: greeting(), until: soon, isCurrent: { true })
        }
        try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
        let received = try OpenVPNChannel.receiveStart(from: pair.runner, until: soon)
        #expect(await sent == nil)
        let sizes = received.clientKey.byteCount() + received.controlKey.byteCount()
        #expect(sizes == OpenVPNStartMessage.maximumKeyBytes)
        #expect(throws: OpenVPNChannelError.notSendable) { _ = try message(record, key: half, control: half + "k") }

        let largest = OpenVPNRecordCoding.maximumBytes, keys = OpenVPNStartMessage.maximumKeyBytes
        #expect(try OpenVPNStartHeader(OpenVPNStartHeader(record: largest, clientKey: keys, controlKey: 0).bytes).record == largest)
        for header in [
            OpenVPNStartHeader(record: largest + 1, clientKey: 0, controlKey: 0), .init(record: 0, clientKey: 0, controlKey: 0),
            .init(record: 1, clientKey: keys + 1, controlKey: 0), .init(record: 1, clientKey: 0, controlKey: keys + 1),
            .init(record: 1, clientKey: keys, controlKey: 1), .init(record: 1, clientKey: 0xFFFF_FFFF, controlKey: 0xFFFF_FFFF),
        ] {
            #expect(throws: OpenVPNChannelError.tooLarge) { try OpenVPNStartHeader(header.bytes) }
        }
    }

    // MARK: Before the start

    @Test(arguments: ["number", "lease", "attempt", "version"])
    func aWrongGreetingGetsNothing(part: String) async throws {
        let pair = try Pair()
        let record = try record()
        async let sent = failure {
            try OpenVPNChannel.start(message(record), on: pair.app, expecting: greeting(), until: soon, isCurrent: { true })
        }
        switch part {
        case "number": try OpenVPNChannel.greet(greeting(8), on: pair.runner, until: soon)
        case "lease": try OpenVPNChannel.greet(greeting(lease: LeaseID()), on: pair.runner, until: soon)
        case "attempt": try OpenVPNChannel.greet(greeting(attempt: AttemptID()), on: pair.runner, until: soon)
        default:
            var bytes: [UInt8] = []
            try greeting().write { bytes = Array($0) }
            let other: [UInt8] = [0, 0, 0, 9]
            try #require(Array(bytes.prefix(4)) != other)
            pair.write(other + bytes.dropFirst(4), to: pair.runner)
        }
        #expect(await sent == .wrongGreeting)
        #expect(pair.waiting(at: pair.runner) == 0)
    }

    /// The other runner's greeting on this channel: neither start sends a key.
    @Test func swappedGreetingsGetNothing() async throws {
        let first = try Pair(), second = try Pair()
        let record = try record()
        async let one = failure {
            try OpenVPNChannel.start(message(record), on: first.app, expecting: greeting(1), until: soon, isCurrent: { true })
        }
        async let two = failure {
            try OpenVPNChannel.start(message(record), on: second.app, expecting: greeting(2), until: soon, isCurrent: { true })
        }
        try OpenVPNChannel.greet(greeting(2), on: first.runner, until: soon)
        try OpenVPNChannel.greet(greeting(1), on: second.runner, until: soon)
        #expect(await one == .wrongGreeting)
        #expect(await two == .wrongGreeting)
        #expect(first.waiting(at: first.runner) == 0 && second.waiting(at: second.runner) == 0)
    }

    @Test func aGreetingAfterACancelGetsNothing() async throws {
        let pair = try Pair()
        let record = try record()
        try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
        let sent = await failure {
            try OpenVPNChannel.start(message(record), on: pair.app, expecting: greeting(), until: soon, isCurrent: { false })
        }
        #expect(sent == .notCurrent)
        #expect(pair.waiting(at: pair.runner) == 0)
    }

    @Test func aSilentRunnerEndsAtTheTimeLimitAndOneThatLeavesAtOnce() async throws {
        let pair = try Pair()
        let record = try record()
        endLater(pair)
        let begin = ContinuousClock.now
        let silent = await failure {
            try OpenVPNChannel.start(
                message(record), on: pair.app, expecting: greeting(), until: begin + .seconds(1), isCurrent: { true })
        }
        #expect(silent == .timedOut)
        #expect(ContinuousClock.now - begin >= .seconds(1))
        pair.hangUp(pair.runner)
        let gone = await failure {
            try OpenVPNChannel.start(message(record), on: pair.app, expecting: greeting(), until: soon, isCurrent: { true })
        }
        #expect(gone == .closed)
    }

    /// The whole greeting is there, but the time that the caller gave is over. A
    /// start that took more time than it was given would accept it.
    @Test func aStartTakesNoMoreTimeThanItWasGiven() async throws {
        let pair = try Pair()
        let record = try record()
        try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
        let over = ContinuousClock.now
        let late = await failure {
            try OpenVPNChannel.start(message(record), on: pair.app, expecting: greeting(), until: over, isCurrent: { true })
        }
        #expect(late == .timedOut)
        #expect(pair.waiting(at: pair.runner) == 0)
    }

    /// The test's own clock passes the limit at the moment when the part is
    /// read, so the speed of the Mac does not matter. It stands at 2 seconds
    /// before that: a wait that starts again when the part is only seen would
    /// last until 6. Both sides read with the same code.
    @Test func aPartDoesNotStartTheTimeAgain() async throws {
        let pair = try Pair()
        pair.write([0, 0, 0, 1], to: pair.app)
        endLater(pair)
        let begin = ContinuousClock.now
        let limit = OpenVPNChannel.Limit(deadline: begin + .seconds(4)) {
            pair.waiting(at: pair.runner) > 0 ? begin + .seconds(2) : begin + .seconds(5)
        }
        let end = await failure { _ = try OpenVPNChannel.receiveStart(from: pair.runner, within: limit) }
        #expect(end == .timedOut)
        #expect(pair.waiting(at: pair.runner) == 0)
        // And the system is asked to wait for what is left, rounded up.
        let left = try OpenVPNChannel.Limit(deadline: begin + .seconds(4)) { begin }.milliseconds()
        #expect(left == 4_001)
    }

    /// So that a wait without an end fails its test instead of holding it. A
    /// test that is over does not keep its sockets for this.
    private func endLater(_ pair: Pair) {
        DispatchQueue.global().asyncAfter(deadline: .now() + 120) { [weak pair] in
            if let pair { pair.hangUp(pair.app) }
        }
    }

    /// The start is larger than what the system holds for a side that does not
    /// read.
    @Test func aRunnerThatStopsReadingCannotHoldTheStart() async throws {
        let record = try record(authority: String(repeating: Self.certificate, count: 480))
        for leaves in [false, true] {
            let pair = try Pair()
            try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
            async let outcome = failure {
                try OpenVPNChannel.start(
                    message(record), on: pair.app, expecting: greeting(), until: .now + .milliseconds(leaves ? 20_000 : 300),
                    isCurrent: { true })
            }
            if leaves {
                for _ in 0..<1_000 where pair.waiting(at: pair.runner) < 4_096 { usleep(10_000) }
                pair.hangUp(pair.runner)
            }
            #expect(await outcome == (leaves ? .closed : .timedOut))
        }
    }

    @Test func bothSidesSeeTheEndWhoeverEndsFirst() async throws {
        let pair = try Pair()
        shutdown(pair.app, SHUT_WR)
        #expect(await failure { try OpenVPNChannel.waitForEnd(of: pair.runner) } == nil)
        OpenVPNChannel.hangUp(pair.runner)
        #expect(await failure { try OpenVPNChannel.waitForEnd(of: pair.app) } == nil)
    }

    /// Password, code and passphrase arrive as they were entered.
    @Test func theSignInArrives() async throws {
        let pair = try Pair()
        let record = try record({
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
            $0.challenge = .init(question: "Code", showsAnswer: true)
        }, locked: true)
        async let sent = failure {
            try OpenVPNChannel.start(
                OpenVPNStartMessage(
                    record, server: record.settings.servers[0], clientKey: secret("key"), controlKey: secret("control"),
                    password: secret("pass word"), code: secret("123456"), keyPassphrase: secret("phrase")),
                on: pair.app, expecting: greeting(), until: soon, isCurrent: { true })
        }
        try OpenVPNChannel.greet(greeting(), on: pair.runner, until: soon)
        let received = try OpenVPNChannel.receiveStart(from: pair.runner, until: soon)
        #expect(await sent == nil)
        let parts = [received.password.text(), received.code.text(), received.keyPassphrase.text()]
        #expect(parts == ["pass word", "123456", "phrase"])
        #expect(received.record.settings.username?.rawValue == "user.a")
        #expect(pair.waiting(at: pair.runner) == 0)
    }

    /// Exactly what the settings ask for: nothing is missing, and nothing goes
    /// out that the server has no use for.
    @Test func aSignInThatDoesNotFitTheSettingsIsNotSendable() throws {
        func refused(
            _ record: OpenVPNRecord, _ password: String? = nil, _ code: String? = nil, _ phrase: String? = nil, question: String? = nil
        ) -> Bool {
            do {
                _ = try OpenVPNStartMessage(
                    record, server: record.settings.servers[0], clientKey: secret("key"), controlKey: secret("key"),
                    password: password.map(secret), code: code.map(secret), keyPassphrase: phrase.map(secret),
                    question: question.map(secret))
                return false
            } catch { return error == .notSendable }
        }
        let plain = try record(), locked = try record(locked: true)
        let named = try record({ $0.asksForPassword = true; $0.username = VPNUsername(rawValue: "user.a") })
        let asks = try record({
            $0.asksForPassword = true
            $0.username = VPNUsername(rawValue: "user.a")
            $0.challenge = .init(question: "Code", showsAnswer: true)
        })
        #expect(!refused(plain) && !refused(named, "p") && !refused(asks, "p", "c") && !refused(locked, nil, nil, "k"))
        #expect(refused(plain, "p") && refused(plain, nil, "c") && refused(plain, nil, nil, "k"))
        #expect(refused(named) && refused(named, "p", "c") && refused(asks, "p") && refused(asks, nil, "c") && refused(locked))
        #expect(try refused(record({ $0.asksForPassword = true }), "p"))
        // The answer to a question replaces the password.
        #expect(!refused(named, nil, "a", question: "q") && !refused(asks, nil, "a", question: "q"))
        #expect(refused(named, "p", "a", question: "q") && refused(named, nil, nil, question: "q") && refused(plain, nil, "a", question: "q"))
        let longest = String(repeating: "p", count: OpenVPNStartMessage.maximumEntryBytes)
        #expect(!refused(named, longest) && refused(named, longest + "p"))
        #expect(throws: OpenVPNChannelError.tooLarge) {
            try OpenVPNStartHeader(OpenVPNStartHeader(record: 1, clientKey: 0, controlKey: 0, password: longest.utf8.count + 1).bytes)
        }
    }

    @Test func onlyAQuestionThatWantsAnAnswerIsOne() throws {
        func read(_ text: String) -> String? {
            guard let question = OpenVPNQuestion(secret(text)) else { return nil }
            return "\(question.showsAnswer) \(question.text)"
        }
        #expect(read("CRV1:R,E:s:dXNlci5h:Code: now?") == "true Code: now?")
        #expect(read("CRV1:R:s:dXNlci5h:") == "false " && read("CRV1:R:s:dXNlcg==:Code") == "false Code")
        for text in ["", "CRV1", "CRV1:R:s:dXNlci5h", "CRV2:R:s:dXNlci5h:Code", "CRV1:E:s:dXNlci5h:Code", "CRV1:R::dXNlci5h:Code",
                     "CRV1:R:s:?:Code", "CRV1:R:s:abc:Code", "CRV1:R:s:a===:Code", "CRV1:R:s:=abc:Code", "CRV1:R:s::" + String(repeating: "x", count: OpenVPNQuestion.maximumBytes)] {
            #expect(read(text) == nil)
        }
    }

    /// The app reads it after the runner has gone.
    @Test func aQuestionWaitsInTheChannel() throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        defer { close(ends[0]) }
        let longest = String(repeating: "q", count: OpenVPNQuestion.maximumBytes)
        try OpenVPNChannel.leave(question: secret(longest), on: ends[1], until: soon)
        #expect(throws: OpenVPNChannelError.notSendable) {
            try OpenVPNChannel.leave(question: secret(longest + "q"), on: ends[1], until: soon)
        }
        close(ends[1])
        let cookie = try OpenVPNChannel.receiveQuestion(from: ends[0], until: soon)
        let arrived = cookie.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        #expect(arrived == longest)
        #expect(throws: OpenVPNChannelError.closed) { _ = try OpenVPNChannel.receiveQuestion(from: ends[0], until: soon) }
    }

    @Test func aQuestionWithoutAWordOrOverTheLimitIsRefused() async throws {
        for (count, reason) in [(0, OpenVPNChannelError.malformed), (OpenVPNQuestion.maximumBytes + 1, .tooLarge)] {
            let pair = try Pair()
            pair.write(UInt32(count).bytes, to: pair.runner)
            #expect(await failure { _ = try OpenVPNChannel.receiveQuestion(from: pair.app, until: soon) } == reason)
        }
    }

    @Test func aRangeWaitsInTheChannel() throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        defer { close(ends[0]) }
        let longest = String(repeating: "r", count: OpenVPNChannel.maximumRangeBytes)
        for text in ["", longest + "r"] {
            #expect(throws: OpenVPNChannelError.notSendable) { try OpenVPNChannel.leave(range: text, on: ends[1], until: soon) }
        }
        try OpenVPNChannel.leave(range: longest, on: ends[1], until: soon)
        #expect(write(ends[1], [0, 0, 0xFF, 0xFF] as [UInt8], 4) == 4)
        close(ends[1])
        #expect(try OpenVPNChannel.receiveRange(from: ends[0], until: soon) == longest)
        #expect(throws: OpenVPNChannelError.tooLarge) { _ = try OpenVPNChannel.receiveRange(from: ends[0], until: soon) }
        #expect(throws: OpenVPNChannelError.closed) { _ = try OpenVPNChannel.receiveRange(from: ends[0], until: soon) }
    }

    @Test func aStartWithOtherKeysThanTheSettingsIsNotSendable() throws {
        func refused(_ record: OpenVPNRecord, client: String? = "key", control: String? = "key") -> Bool {
            do {
                _ = try OpenVPNStartMessage(
                    record, server: record.settings.servers[0], clientKey: client.map(secret), controlKey: control.map(secret))
                return false
            } catch { return error == .notSendable }
        }
        #expect(try !refused(record()))
        // The keys are exactly those that the settings ask for.
        #expect(try refused(record(), client: nil))
        #expect(try refused(record(), control: nil))
        #expect(try refused(record({ $0.controlKeyKind = nil })))
        #expect(try refused(record({ $0.clientCertificate = nil })))
        let other = OpenVPNSettings.Server(endpoint: try VPNEndpoint(host: "c.example.com", port: 1_194), transport: .udp)
        #expect(throws: OpenVPNChannelError.notSendable) {
            _ = try OpenVPNStartMessage(record(), server: other, clientKey: secret("key"), controlKey: secret("key"))
        }
    }

    // MARK: What the runner refuses

    private func received(_ bytes: [UInt8], closes: Bool = true) async throws -> OpenVPNChannelError? {
        let pair = try Pair()
        pair.write(bytes, to: pair.app)
        if closes { shutdown(pair.app, SHUT_WR) }
        return await failure { _ = try OpenVPNChannel.receiveStart(from: pair.runner, until: .now + .milliseconds(closes ? 20_000 : 200)) }
    }

    @Test func aDamagedStartIsRefused() async throws {
        let record = try record({ $0.servers.removeLast() })
        let data = Array(try OpenVPNRecordCoding.encode(record))
        let whole = OpenVPNStartHeader(record: data.count, clientKey: 3, controlKey: 3).bytes + data + Array("keykey".utf8)
        #expect(try await received(whole) == nil)
        let header = OpenVPNStartHeader.byteCount
        for count in [0, 3, header - 1, header, header + data.count, whole.count - 1] {
            #expect(try await received(Array(whole.prefix(count))) == (count == 0 ? .closed : .cut))
        }
        #expect(try await received(Array(whole.dropLast()), closes: false) == .timedOut)
        #expect(try await received([0, 0, 0, 1] + whole.dropFirst(4)) == .otherVersion)
        #expect(try await received([0, 0, 0, 2] + whole.dropFirst(4)) == .otherVersion)
        // The last word of the header is a yes or a no, and nothing else.
        for other: [UInt8] in [[0, 0, 0, 2], [1, 0, 0, 1], [255, 255, 255, 255]] {
            #expect(try await received(Array(whole.prefix(header - 4)) + other + whole.dropFirst(header)) == .malformed)
        }
        // A key that the settings do not ask for, one too few, more than one
        // server, and settings that are none.
        let keys = Array("keykey".utf8)
        #expect(try await received(OpenVPNStartHeader(record: data.count, clientKey: 6, controlKey: 0).bytes + data + keys) == .malformed)
        let two = Array(try OpenVPNRecordCoding.encode(self.record()))
        #expect(try await received(OpenVPNStartHeader(record: two.count, clientKey: 3, controlKey: 3).bytes + two + keys) == .malformed)
        #expect(try await received(OpenVPNStartHeader(record: 2, clientKey: 3, controlKey: 3).bytes + Array("{}".utf8) + keys) == .malformed)
    }

    /// Everything is there to be read, and the time ends at one look at the
    /// clock after the other: before a wait, after it, and at the very end.
    @Test func aStartThatIsCompleteTooLateIsRefused() throws {
        final class Clock: Sendable {
            private let looks = OSAllocatedUnfairLock(initialState: 0)
            let start = ContinuousClock.now
            var count: Int { looks.withLock { $0 } }
            /// Past the limit from look number `last` on.
            func limit(endsAt last: Int) -> OpenVPNChannel.Limit {
                .init(deadline: start + .seconds(1)) { [self] in
                    let look = looks.withLock { $0 += 1; return $0 }
                    return look < last ? start : start + .seconds(1)
                }
            }
        }
        let data = Array(try OpenVPNRecordCoding.encode(record({ $0.servers.removeLast() })))
        let whole = OpenVPNStartHeader(record: data.count, clientKey: 3, controlKey: 3).bytes + data + Array("keykey".utf8)
        func received(endsAt last: Int) throws -> (OpenVPNChannelError?, looks: Int) {
            let pair = try Pair(), clock = Clock()
            pair.write(whole, to: pair.app)
            do {
                _ = try OpenVPNChannel.receiveStart(from: pair.runner, within: clock.limit(endsAt: last))
                return (nil, clock.count)
            } catch { return (error as? OpenVPNChannelError, clock.count) }
        }
        let inTime = try received(endsAt: .max)
        #expect(inTime.0 == nil)
        // Four parts, each with a look before and after its wait, and the end.
        #expect(inTime.looks == 9)
        for last in 1...inTime.looks {
            let late = try received(endsAt: last)
            #expect(late.0 == .timedOut && late.looks == last, "look \(last)")
        }
    }

    @Test func aWordAfterTheStartIsAFault() async throws {
        let pair = try Pair()
        pair.write([1], to: pair.app)
        #expect(await failure { try OpenVPNChannel.waitForEnd(of: pair.runner) } == .malformed)
    }

    @Test func aNumberHasOneLength() {
        #expect(OpenVPNGreeting(lease: lease, attempt: attempt, number: Array(repeating: 1, count: 31)) == nil)
    }
}

extension Optional where Wrapped == SecretBytes {
    fileprivate borrowing func text() -> String {
        switch self {
        case .none: ""
        case .some(let secret): secret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        }
    }
}
