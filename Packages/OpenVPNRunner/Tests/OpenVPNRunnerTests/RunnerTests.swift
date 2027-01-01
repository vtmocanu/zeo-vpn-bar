import Darwin
@testable import EngineRunnerProtocol
import Foundation
import OpenVPNChannel
import PrivilegedIPC
import Testing
import VPNCore
@testable import OpenVPNRunnerCore

// The whole program, on a thread of its own, with the test as the helper on the
// control socket and as the app on the private channel.

private final class Program: @unchecked Sendable {
    let helper: Int32
    let app: Int32
    /// Of the control socket.
    let runnerEnd: Int32
    private let ends: [Int32]
    private let done = DispatchSemaphore(value: 0)
    private let watchers = DispatchGroup()
    private var code: Int32?
    /// When it ended. To be read only after `exitCode()`.
    private(set) var ended: ContinuousClock.Instant?

    /// With `isFull`, nothing that the runner says to the helper gets through.
    init(patience: Duration = .seconds(20), isFull: Bool = false) throws {
        func pair(_ type: Int32) throws -> [Int32] {
            var ends: [Int32] = [-1, -1]
            try #require(socketpair(AF_UNIX, type, 0, &ends) == 0)
            return ends
        }
        let control = try pair(SOCK_STREAM), tunnel = try pair(SOCK_DGRAM), channel = try pair(SOCK_STREAM)
        helper = control[0]
        app = channel[0]
        runnerEnd = control[1]
        ends = control + tunnel + channel
        var limit = timeval(tv_sec: 40, tv_usec: 0)
        setsockopt(helper, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        // Before the runner starts: a read of it would fail on a descriptor
        // that does not wait for this moment.
        if isFull {
            do { try Self.fill(runnerEnd) } catch {
                // No runner uses them, and nobody can call `finish()`.
                for end in ends { close(end) }
                throw error
            }
        }
        let thread = Thread { [self] in
            code = OpenVPNRunnerMain.run(
                arguments: ["runner", EngineRunnerProtocolContract.tunnelModeArgument], socket: control[1], tunnel: tunnel[1],
                channel: channel[1], patience: patience, watchers: watchers)
            ended = .now
            done.signal()
        }
        thread.stackSize = 8 << 20
        thread.start()
    }

    var isRunning: Bool {
        guard done.wait(timeout: .now()) == .success else { return true }
        done.signal()
        return false
    }

    /// The exit code. Nil when it still runs after the time.
    func exitCode() -> Int32? {
        guard done.wait(timeout: .now() + 40) == .success else { return nil }
        done.signal()
        return code
    }

    /// The program's threads end when both sockets are shut.
    func finish() {
        shutdown(helper, SHUT_RDWR)
        shutdown(app, SHUT_RDWR)
        // Descriptors that a thread still uses stay open: their numbers would
        // soon be those of another test.
        guard exitCode() != nil, watchers.wait(timeout: .now() + 20) == .success else {
            Issue.record("the runner or one of its watchers still runs")
            return
        }
        for end in ends { close(end) }
    }

    func tell(_ command: consuming TunnelRunnerCommand) throws {
        try RunnerFrameIO.writeFrame(RunnerFrameCodec.encode(command), to: helper, stream: .helperToTunnel)
    }

    private var budget = RunnerStreamBudget()

    /// The next event; it throws at the end of the socket.
    func event() throws -> TunnelRunnerEvent {
        let frame = try RunnerFrameIO.readFrame(from: helper, stream: .tunnelToHelper, budget: &budget)
        var event: TunnelRunnerEvent?
        try frame.withUnsafeBytes { event = try RunnerFrameCodec.decodeTunnelEvent($0) }
        return try #require(event)
    }

    private static func fill(_ runnerEnd: Int32) throws {
        let bytes = [UInt8](repeating: 0, count: 1_024), flags = fcntl(runnerEnd, F_GETFL)
        // MSG_DONTWAIT does not work for sending.
        try #require(fcntl(runnerEnd, F_SETFL, flags | O_NONBLOCK) == 0)
        while send(runnerEnd, bytes, bytes.count, 0) > 0 {}
        while send(runnerEnd, bytes, 1, 0) > 0 {}
        try #require(errno == EAGAIN || errno == ENOBUFS)
        try #require(fcntl(runnerEnd, F_SETFL, flags) == 0)
    }

    /// Closes the helper's end, as when its process is gone. After a shutdown
    /// alone the runner could still write its last event. The number stays
    /// taken until `finish()`.
    func loseTheHelper() throws {
        let nothing = open("/dev/null", O_RDWR)
        try #require(nothing >= 0)
        defer { close(nothing) }
        try #require(dup2(nothing, helper) == helper)
    }

    /// The runner's greeting is there, so it waits for the app's start now.
    var hasGreeted: Bool {
        var entry = pollfd(fd: app, events: Int16(POLLIN), revents: 0)
        return poll(&entry, 1, 20_000) == 1 && entry.revents & Int16(POLLIN) != 0
    }

    /// The app sees the end of the channel.
    var appSeesTheEnd: Bool {
        // The start has made this end one that does not wait.
        var entry = pollfd(fd: app, events: Int16(POLLIN), revents: 0)
        guard poll(&entry, 1, 20_000) == 1 else { return false }
        var byte: UInt8 = 0
        return recv(app, &byte, 1, 0) == 0
    }
}

private struct Attempt {
    let lease = LeaseID(), id = AttemptID(), number = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
    let record: OpenVPNRecord
    var server: OpenVPNSettings.Server { record.settings.servers[0] }

    /// With one, the profile asks for a sign-in.
    private let password: String?

    init(authority: String, certificate: String?, port: Int, password: String? = nil) throws {
        self.password = password
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: port)
        var settings = OpenVPNSettings(
            servers: [.init(endpoint: endpoint, transport: .udp)], trust: .authority(authority, mark: .extendedKeyUsage, name: nil))
        settings.clientCertificate = certificate
        if password != nil { (settings.asksForPassword, settings.username) = (true, VPNUsername(rawValue: "user.a")) }
        record = OpenVPNRecord(importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: false)
    }

    /// The helper's part.
    func start(_ change: (host: String, trust: OpenVPN.ServerTrust)? = nil) throws -> OpenVPNStartCommand {
        try OpenVPNStartCommand(
            server: VPNEndpoint(host: change?.host ?? server.endpoint.host, port: Int(server.endpoint.port)), transport: server.transport,
            gatewayAddress: #require(IPAddressLiteral(rawValue: TestServer.address)), leaseID: lease, attemptID: id, number: number,
            trustDigest: #require(OpenVPNTrustDigest(change?.trust ?? record.settings.trust)))
    }

    /// The app's part.
    func send(to program: Program, key: [UInt8]?, usesServerRoutes: Bool = true) throws {
        let message = try OpenVPNStartMessage(record, server: server, clientKey: key.map { SecretBytes(copying: $0) }, controlKey: nil,
            password: password.map { SecretBytes(copying: Array($0.utf8)) }, usesServerRoutes: usesServerRoutes)
        try OpenVPNChannel.start(
            message, on: program.app, expecting: #require(OpenVPNGreeting(lease: lease, attempt: id, number: number)),
            until: .now + .seconds(20), isCurrent: { true })
    }
}

@Suite("The runner program without a server", .timeLimit(.minutes(2)))
struct RunnerStartTests {
    private static let authority = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"

    private func attempt() throws -> Attempt { try Attempt(authority: Self.authority, certificate: Self.authority, port: 1_194) }

    @Test func onlyTheTunnelModeRuns() {
        for arguments in [[], ["runner"], ["runner", "auth"], ["runner", "tunnel", "x"]] {
            #expect(OpenVPNRunnerMain.run(arguments: arguments, socket: -1, tunnel: -1, channel: -1) == 64)
        }
    }

    @Test(arguments: ["host", "trust"])
    func settingsForAnotherServerAreRefused(what: String) throws {
        let program = try Program(), attempt = try attempt()
        defer { program.finish() }
        let other = OpenVPN.ServerTrust.authority(Self.authority, mark: .both, name: nil)
        try program.tell(.openVPNStart(attempt.start(
            what == "host" ? ("other.example.com", attempt.record.settings.trust) : (attempt.server.endpoint.host, other))))
        try attempt.send(to: program, key: Array("key".utf8))
        #expect(program.exitCode() == OpenVPNRunnerMain.fault)
        #expect(throws: RunnerProtocolError.endOfStream) {
            shutdown(program.runnerEnd, SHUT_RDWR)
            _ = try program.event()
        }
    }

    /// Before the app has sent anything.
    @Test func aStopEndsTheWaitForTheStart() throws {
        let program = try Program(), attempt = try attempt()
        defer { program.finish() }
        try program.tell(.openVPNStart(attempt.start()))
        try program.tell(.stop)
        #expect(try program.event() == .exited(.engineExited))
        #expect(program.exitCode() == 0)
    }

    @Test func anAppThatLeavesEndsTheWaitForTheStart() throws {
        let program = try Program(), attempt = try attempt()
        defer { program.finish() }
        try program.tell(.openVPNStart(attempt.start()))
        shutdown(program.app, SHUT_RDWR)
        #expect(try program.event() == .exited(.engineExited))
        #expect(program.exitCode() == 0)
    }

    /// Not a decision of the app, so there is no last event.
    @Test func aStartThatIsCutIsAFault() throws {
        let program = try Program(), attempt = try attempt()
        defer { program.finish() }
        try program.tell(.openVPNStart(attempt.start()))
        #expect(write(program.app, [0, 0, 0, 1], 4) == 4)
        shutdown(program.app, SHUT_WR)
        #expect(program.exitCode() == OpenVPNRunnerMain.fault)
    }

    @Test func aStopDuringTheStartIsNoFault() throws {
        let program = try Program(), attempt = try attempt()
        defer { program.finish() }
        try program.tell(.openVPNStart(attempt.start()))
        #expect(write(program.app, [0, 0, 0, 1], 4) == 4)
        try #require(program.hasGreeted)
        try program.tell(.stop)
        #expect(try program.event() == .exited(.engineExited))
        #expect(program.exitCode() == 0)
    }

    @Test func aSilentAppEndsAtTheTimeLimit() throws {
        let program = try Program(patience: .milliseconds(200)), attempt = try attempt()
        defer { program.finish() }
        try program.tell(.openVPNStart(attempt.start()))
        #expect(program.exitCode() == OpenVPNRunnerMain.fault)
    }

    /// Long before the start's own time limit, which has the same exit code.
    @Test func aHelperThatIsGoneEndsIt() throws {
        let program = try Program(patience: .seconds(120)), attempt = try attempt()
        defer { program.finish() }
        try program.tell(.openVPNStart(attempt.start()))
        try #require(program.hasGreeted)
        try program.loseTheHelper()
        #expect(program.exitCode() == OpenVPNRunnerMain.fault)
    }

    @Test func aSecondCommandOrOneOfTheOtherRunnerIsAFault() throws {
        let second = try Program(), attempt = try attempt()
        defer { second.finish() }
        try second.tell(.openVPNStart(attempt.start()))
        try second.tell(.openVPNStart(attempt.start()))
        #expect(second.exitCode() == OpenVPNRunnerMain.fault)
        let reconnect = try Program()
        defer { reconnect.finish() }
        try reconnect.tell(.reconnect(deadline: .max))
        #expect(reconnect.exitCode() == OpenVPNRunnerMain.fault)
    }
}

@Suite("What the runner tells the helper", .timeLimit(.minutes(1)))
struct VoiceTests {
    /// Reads all events on a thread of its own, so that the voice never waits
    /// for a full socket. The socket is the listener's from then on.
    private final class Listener: @unchecked Sendable {
        private let done = DispatchSemaphore(value: 0)
        private var events: [TunnelRunnerEvent] = []
        private var failure: (any Error)?

        init(_ socket: Int32) {
            Thread.detachNewThread { [self] in
                // The test has no pauses between the reconnects, a server has.
                var budget = RunnerStreamBudget(framesPerSecond: 1_000, burst: 1_000)
                do {
                    while true {
                        let frame = try RunnerFrameIO.readFrame(from: socket, stream: .tunnelToHelper, budget: &budget)
                        try frame.withUnsafeBytes { events.append(try RunnerFrameCodec.decodeTunnelEvent($0)) }
                    }
                } catch RunnerProtocolError.endOfStream {} catch { failure = error }
                close(socket)
                done.signal()
            }
        }

        func all() throws -> [TunnelRunnerEvent] {
            try #require(done.wait(timeout: .now() + 20) == .success)
            if let failure { throw failure }
            return events
        }
    }

    @Test func anAnswerCountsAlsoWhileTheRunIsStopped() {
        let brake = Brake(channel: -1, watchers: DispatchGroup())
        let voice = Voice(socket: -1, brake: brake)
        voice.say(.waiting)
        #expect(!voice.hadAnswer)
        brake.pull()
        voice.say(.answered)
        #expect(voice.hadAnswer && !brake.wasFault)
    }

    /// The helper keeps the last 16 lines.
    @Test func reconnectsDoNotPushOutTheFirstNotes() throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        var mine = ends
        defer { for end in mine { close(end) } }
        var limit = timeval(tv_sec: 5, tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        try #require(setsockopt(ends[0], SOL_SOCKET, SO_RCVTIMEO, &limit, size) == 0)
        try #require(setsockopt(ends[1], SOL_SOCKET, SO_SNDTIMEO, &limit, size) == 0)
        let voice = Voice(socket: ends[1], brake: Brake(channel: -1, watchers: DispatchGroup()))

        var collector = NetworkCollector(gateway: try #require(IPAddressLiteral(rawValue: "192.0.2.1")))
        do {
            let taken = collector.address("198.51.100.6", prefix: 24, isIPv6: false)
            try #require(taken)
        }
        collector.defaultRoute(ipv4: true, ipv6: false)
        collector.unreadRoute("a.example.com", mask: "", isIPv6: false, isExcluded: true)
        let report = try collector.report()
        let old = OpenVPNProtection(cipher: .aes256CBC, digest: .sha256, unpacksCompression: true)
        let new = OpenVPNProtection(cipher: .aes256GCM, digest: nil, unpacksCompression: false)
        let listener = Listener(ends[0])
        mine = [ends[1]]
        voice.say(.network(report, new))
        voice.say(.connected)
        let rounds = EngineRunnerProtocolContract.diagnosticRetainedLines + 1
        for _ in 0..<rounds {
            voice.say(.reconnecting)
            voice.say(.protection(old))
            voice.say(.connected)
            voice.say(.reconnecting)
            voice.say(.protection(new))
            voice.say(.connected)
        }
        shutdown(ends[1], SHUT_WR)
        let events = try listener.all()
        let notes = events.compactMap { if case .diagnostic(let line) = $0 { line.rawValue } else { nil } }
        let repairs = events.count { $0 == .reconnecting }
        #expect(notes == [OpenVPNNote.wideRoute, .unreadableRoute, .oldCipher, .compression].map(\.rawValue))
        #expect(repairs == 2 * rounds)
    }

    /// The helper gets the new one with the repair, and no second note.
    @Test func anotherOfferComesWithTheReconnect() throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        var mine = ends
        defer { for end in mine { close(end) } }
        var limit = timeval(tv_sec: 5, tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        try #require(setsockopt(ends[0], SOL_SOCKET, SO_RCVTIMEO, &limit, size) == 0)
        try #require(setsockopt(ends[1], SOL_SOCKET, SO_SNDTIMEO, &limit, size) == 0)
        let voice = Voice(socket: ends[1], brake: Brake(channel: -1, watchers: DispatchGroup()))
        func report(halves: [String]) throws -> OpenVPNNetworkReport {
            var collector = NetworkCollector(gateway: try #require(IPAddressLiteral(rawValue: "192.0.2.1")))
            var taken = collector.address("198.51.100.6", prefix: 24, isIPv6: false)
            try #require(taken)
            for half in halves {
                taken = collector.route(half, prefix: 1, isIPv6: false, isExcluded: false)
                try #require(taken)
            }
            return try collector.report()
        }
        let (first, second) = (try report(halves: ["0.0.0.0", "128.0.0.0"]), try report(halves: ["0.0.0.0"]))
        #expect(first != second && first.hasSameSettings(as: second))
        #expect(!first.hasSameSettings(as: try report(halves: [])))
        // It closes its end.
        let listener = Listener(ends[0])
        mine = [ends[1]]
        voice.say(.network(first, OpenVPNProtection(cipher: .aes256GCM, digest: nil, unpacksCompression: false)))
        voice.say(.connected)
        voice.say(.reconnecting)
        voice.say(.offer(second.metadata))
        voice.say(.connected)
        shutdown(ends[1], SHUT_WR)
        let events = try listener.all()
        #expect(events.count { if case .diagnostic = $0 { true } else { false } } == 2)
        #expect(events.contains(.up(first.metadata)) && events.last == .metadata(second.metadata))
        #expect(first.metadata.allTrafficIPv4 == .explicit && second.metadata.allTrafficIPv4 == .none)
    }

    @Test func aWishForAllTrafficIsOnlyAnotherOffer() throws {
        func report(redirects: Bool) throws -> OpenVPNNetworkReport {
            var collector = NetworkCollector(gateway: try #require(IPAddressLiteral(rawValue: "192.0.2.1")))
            let taken = collector.address("198.51.100.6", prefix: 24, isIPv6: false)
            try #require(taken)
            if redirects { collector.defaultRoute(ipv4: true, ipv6: false) }
            return try collector.report()
        }
        let (without, with) = (try report(redirects: false), try report(redirects: true))
        #expect(!without.hasWideRoute && with.hasWideRoute)
        #expect(without.hasSameSettings(as: with) && with.hasSameSettings(as: without))
    }

    /// A message of the server can change the offer while the connection stays
    /// up. The helper takes settings only in a repair, and only so many.
    @Test func anOfferWithoutAReconnectIsToldAsARepair() throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        var mine = ends
        defer { for end in mine { close(end) } }
        var limit = timeval(tv_sec: 5, tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        try #require(setsockopt(ends[0], SOL_SOCKET, SO_RCVTIMEO, &limit, size) == 0)
        try #require(setsockopt(ends[1], SOL_SOCKET, SO_SNDTIMEO, &limit, size) == 0)
        let voice = Voice(socket: ends[1], brake: Brake(channel: -1, watchers: DispatchGroup()))
        func report(redirects: Bool) throws -> OpenVPNNetworkReport {
            var collector = NetworkCollector(gateway: try #require(IPAddressLiteral(rawValue: "192.0.2.1")))
            let taken = collector.address("198.51.100.6", prefix: 24, isIPv6: false)
            try #require(taken)
            if redirects { collector.defaultRoute(ipv4: true, ipv6: false) }
            return try collector.report()
        }
        let (without, with) = (try report(redirects: false), try report(redirects: true))
        let listener = Listener(ends[0])
        mine = [ends[1]]
        voice.say(.network(without, OpenVPNProtection(cipher: .aes256GCM, digest: nil, unpacksCompression: false)))
        voice.say(.connected)
        // The same again is nothing to tell.
        voice.say(.offer(without.metadata))
        voice.say(.connected)
        for round in 0..<(Voice.maximumOfferRepairs + 2) {
            voice.say(.offer(round.isMultiple(of: 2) ? with.metadata : without.metadata))
            voice.say(.connected)
        }
        shutdown(ends[1], SHUT_WR)
        let events = try listener.all()
        #expect(events.count { $0 == .reconnecting } == Voice.maximumOfferRepairs)
        let sent = events.compactMap { if case .metadata(let value) = $0 { value.allTrafficIPv4 } else { nil } }
        #expect(sent == [.explicit, .none, .explicit, .none])
    }
}

@Suite("The runner program with a server", .serialized, .enabled(if: TestServer.program != nil, "needs TestServer/build.sh"),
       .timeLimit(.minutes(2)))
final class RunnerConnectionTests {
    private static let sharedKeys = Result { try TestKeys() }
    private let keys: TestKeys

    init() throws { keys = try Self.sharedKeys.get() }

    private func attempt(_ server: TestServer, password: String? = nil) throws -> Attempt {
        try Attempt(authority: keys.text("ca.crt"), certificate: keys.text("client.crt"), port: Int(server.port), password: password)
    }

    /// The app may send the same sign-in to the next server only after this.
    @Test func aSilentServerIsNamedAsOne() throws {
        let server = try TestServer(keys)
        server.stop()
        let program = try Program()
        defer { program.finish() }
        try connect(program, attempt(server))
        let event = try program.event()
        #expect(try event == note(.noAnswer) || event == note(.unreachable))
        #expect(try program.event() == .exited(.gatewayUnreachable))
        #expect(program.exitCode() == 0)
    }

    @Test func anEarlierAnswerIsNotForgotten() {
        for end in [OpenVPNConnectionEnd.noAnswer, .unreachable] {
            #expect(end.inRun(hadAnswer: false, wasUp: false) == end)
            #expect(end.inRun(hadAnswer: true, wasUp: false) == .serverLost && end.inRun(hadAnswer: true, wasUp: true) == .serverLost)
        }
        #expect(OpenVPNConnectionEnd.serverLost.exitCode == .gatewayUnreachable && OpenVPNConnectionEnd.serverLost.note == .serverLost)
        #expect(OpenVPNConnectionEnd.signInRejected.inRun(hadAnswer: true, wasUp: false) == .signInRejected)
    }

    /// At the start the question goes to the app. When the keys are renewed it
    /// does not, whether or not the app has seen that there was a connection.
    @Test(arguments: [false, true])
    func onlyAQuestionAtTheStartIsLeftForTheApp(isLater: Bool) throws {
        let question = "CRV1:R:c3RhdGU=:dXNlci5h:Code"
        let count = Count()
        let server = try TestServer(keys, options: isLater ? ["reneg-sec 5"] : [], signIn: { _ in
            isLater && count.next() == 1 ? .accept : .ask(question)
        })
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        try connect(program, attempt(server, password: "first password"))
        if isLater {
            #expect(try program.event() == .tlsConnected)
            guard case .up = try program.event() else { Issue.record("not up"); return }
        }
        #expect(try program.event() == note(isLater ? .signInNeeded : .challenge))
        #expect(try program.event() == .exited(.sessionRejected))
        #expect(program.exitCode() == 0)
        // The test's program shares the channel's other end, so it stays open.
        var asked = ""
        do throws(OpenVPNChannelError) {
            let cookie = try OpenVPNChannel.receiveQuestion(from: program.app, until: .now + .seconds(2))
            asked = cookie.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        } catch { #expect(isLater && error == .timedOut) }
        #expect(asked == (isLater ? "" : question))
    }

    private final class Count: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        func next() -> Int { lock.withLock { count += 1; return count } }
    }

    private func connect(_ program: Program, _ attempt: Attempt) throws {
        try program.tell(.openVPNStart(attempt.start()))
        try attempt.send(to: program, key: keys.bytes("client.key"))
    }

    private func note(_ note: OpenVPNNote) throws -> TunnelRunnerEvent {
        .diagnostic(try #require(EngineDiagnosticLine(rawValue: note.rawValue)))
    }

    @Test(arguments: ["helper", "app"])
    func connectsAndEndsWhenEitherSideWantsIt(who: String) throws {
        let server = try TestServer(keys, options: ["push \"route 203.0.113.0 255.255.255.0\"", "push \"redirect-gateway def1\""])
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        try connect(program, attempt(server))
        #expect(try program.event() == note(.wideRoute))
        #expect(try program.event() == .tlsConnected)
        guard case .up(let metadata) = try program.event() else { Issue.record("not up"); return }
        #expect(metadata.gatewayAddress.rawValue == TestServer.address)
        #expect(metadata.allTrafficIPv4 == .explicit && metadata.allTrafficIPv6 == .none)
        #expect(metadata.ipv4SplitInclude.map(\.rawValue) == ["203.0.113.0/24", "198.51.100.0/24"])
        if who == "helper" { try program.tell(.stop) } else { shutdown(program.app, SHUT_WR) }
        #expect(program.appSeesTheEnd)
        #expect(try program.event() == .exited(.engineExited))
        #expect(program.exitCode() == 0)
    }

    /// The runner waits in a write for a helper that does not read.
    @Test func aHelperThatDoesNotReadCannotHoldIt() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let program = try Program(isFull: true)
        defer { program.finish() }
        do { try connect(program, attempt(server)) } catch {
            // Until here the runner has said nothing to the helper, so a
            // helper that does not read cannot be what holds it.
            let state = program.isRunning ? "still runs" : "has ended with \(program.exitCode() ?? -1)"
            Issue.record("the start failed with \(error), and the runner \(state)")
            return
        }
        // The server has sent its settings, so the runner has something to say.
        // The time is from before the look that finds them, so a pause of this
        // test cannot make the wait look shorter.
        let deadline = ContinuousClock.now + .seconds(20)
        var clock = ContinuousClock.now
        while !server.logText.contains("PUSH_REPLY"), clock < deadline {
            usleep(20_000)
            clock = .now
        }
        try #require(server.logText.contains("PUSH_REPLY"))
        #expect(program.isRunning)
        try #require(program.exitCode() == OpenVPNRunnerMain.fault)
        // It waited in the write for its 5 seconds. A fault would end it at once.
        let ended = try #require(program.ended)
        #expect(ended - clock > .seconds(4))
    }

    /// The range goes to the app alone: the helper hears a fixed line.
    @Test func anExclusionThatCannotBeReadIsNamedToTheApp() throws {
        let server = try TestServer(keys, options: [
            "push \"route 203.0.113.0 255.255.255.0\"", "push \"route a.invalid 255.255.255.255 net_gateway\"",
        ])
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        try connect(program, attempt(server))
        #expect(try program.event() == note(.unreadableExclusion))
        #expect(try program.event() == .exited(.invalidMetadata))
        #expect(program.exitCode() == 0)
        #expect(try OpenVPNChannel.receiveRange(from: program.app, until: .now + .seconds(20)) == "a.invalid")
    }

    /// The app says that the server's routes are not used: it stays connected.
    @Test func withoutTheServersRoutesTheExclusionIsAWarning() throws {
        let server = try TestServer(keys, options: [
            "push \"route 203.0.113.0 255.255.255.0\"", "push \"route a.invalid 255.255.255.255 net_gateway\"",
        ])
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        let attempt = try attempt(server)
        try program.tell(.openVPNStart(attempt.start()))
        try attempt.send(to: program, key: keys.bytes("client.key"), usesServerRoutes: false)
        #expect(try program.event() == note(.unreadableRoute))
        #expect(try program.event() == .tlsConnected)
        guard case .up = try program.event() else { Issue.record("not up"); return }
    }

    /// The server itself, by its name in the settings or by its address with a
    /// number that is not valid. And a range with no applied route around it.
    @Test(arguments: [
        ("vpn.example.com 255.255.255.255 net_gateway", true), ("\(TestServer.address) 255.255.255.255 net_gateway bad", true),
        ("a.invalid 255.255.255.255 net_gateway", false),
    ])
    func anExclusionWithoutEffectIsAWarning(route: String, hasOtherRoute: Bool) throws {
        let server = try TestServer(
            keys, options: ["push \"route \(route)\""] + (hasOtherRoute ? ["push \"route 203.0.113.0 255.255.255.0\""] : []))
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        try connect(program, attempt(server))
        #expect(try program.event() == note(.unreadableRoute))
        #expect(try program.event() == .tlsConnected)
        guard case .up = try program.event() else { Issue.record("not up"); return }
    }

    @Test func aServerThatStartsOverIsOneRepair() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        try connect(program, attempt(server))
        #expect(try program.event() == .tlsConnected)
        guard case .up(let metadata) = try program.event() else { Issue.record("not up"); return }
        server.restart()
        #expect(try program.event() == .reconnecting)
        #expect(try program.event() == .metadata(metadata))
        // Nothing else was said about it.
        try program.tell(.stop)
        #expect(try program.event() == .exited(.engineExited))
    }

    @Test func aServerWithAnotherAuthorityIsNotAccepted() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let program = try Program()
        defer { program.finish() }
        // The client's own certificate signs nothing.
        try connect(program, Attempt(authority: keys.text("client.crt"), certificate: keys.text("client.crt"), port: Int(server.port)))
        #expect(try program.event() == note(.serverCertificate))
        #expect(try program.event() == .exited(.pinMismatch))
        #expect(program.exitCode() == 0)
    }
}
