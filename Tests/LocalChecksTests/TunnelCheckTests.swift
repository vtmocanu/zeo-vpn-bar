import Darwin
import Foundation
import os
import Testing
import VPNCore
@testable import LocalChecks

/// Sockets of one tunnel that a test answers for. It has no system lookup.
final class FakeTunnel: CheckSockets, @unchecked Sendable {
    private let lock = NSLock()
    private var bindings: [TunnelBinding] = []
    private var asked: [String] = []
    let answer: CheckObservation
    let connection: FakeTransport

    init(answer: CheckObservation = .notSent, connections: [String: ConnectOutcome] = [:], isSlowToStop: Bool = false) {
        self.answer = answer
        connection = FakeTransport(answers: connections, isSlowToStop: isSlowToStop)
    }

    var used: [TunnelBinding] { lock.withLock { bindings } }
    var questions: [String] { lock.withLock { asked } }

    func sockets(_ binding: TunnelBinding) -> any CheckSockets {
        lock.withLock { bindings.append(binding) }
        return self
    }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome { await connection.connect(to: address, port: port) }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation {
        lock.withLock { asked.append("\(question.name.rawValue) \(resolver.rawValue)") }
        return answer
    }
}

/// PRD #53: a VPN's check uses its tunnel or nothing.
@Suite("Tunnel checks", .timeLimit(.minutes(5)))
struct TunnelCheckTests {
    static let profile = ProfileID()

    static func path() throws -> TunnelPath { try #require(TunnelPath(interfaceName: "lo0")) }

    static func connect(_ host: String = "192.0.2.1", profile: ProfileID = profile) throws -> CheckDefinition {
        try CheckDefinition(kind: .tcpConnect(try VPNEndpoint(host: host, port: 443), expect: .connects), scope: .profile(profile))
    }

    /// Asked again when a busy Mac did not answer within the question's second.
    static func way(to address: IPAddressLiteral) async -> SystemRoute {
        var answer = await RouteQuestion.ask(address)
        for _ in 0..<20 where answer == .unknown { answer = await RouteQuestion.ask(address) }
        return answer
    }

    static func named(_ expect: CheckDefinition.ConnectExpectation = .connects) throws -> CheckDefinition {
        try CheckDefinition(
            kind: .resolvedConnect(try VPNEndpoint(host: "git.work.example.com", port: 443), resolver: try address("198.51.100.53"), expect: expect),
            scope: .profile(profile)
        )
    }

    static func query(resolver: String = "198.51.100.53") throws -> CheckDefinition {
        let name = try CheckDefinition.name("git.work.example.com")
        return try CheckDefinition(kind: .resolverQuery(resolver: try address(resolver), name: name, expect: .anyAddress), scope: .profile(profile))
    }

    static func runner(
        _ tunnel: FakeTunnel, _ transport: FakeTransport = FakeTransport(), route: (@Sendable (IPAddressLiteral) async -> SystemRoute)? = nil
    ) -> CheckRunner {
        CheckRunner(transport: transport, tunnelSockets: tunnel.sockets, route: route, clock: ManualClock())
    }

    @Test("example data answers a VPN's check too, although a real interface has the tunnel's name")
    func examples() async throws {
        let runner = CheckRunner(examples: CheckExamples(addresses: [try address("198.51.100.14")], refusedPorts: [5432]), clock: ManualClock())
        // Nothing real can answer at this documentation address.
        let check = try Self.connect()
        await runner.use([check])
        await runner.use(.usable(try Self.path()), for: Self.profile)
        #expect(try CheckRunnerTests.finished(await runner.run(check)).observation == .connected(address("192.0.2.1")))
        await runner.stop()
    }

    // MARK: Definition

    @Test("a VPN's check can name no path outside the tunnel, and this Mac's cannot be one of a VPN")
    func scopes() throws {
        let scope = CheckDefinition.Scope.profile(Self.profile)
        let name = try CheckDefinition.name("example.org")
        #expect(throws: CheckValidationError.notForScope) { try CheckDefinition(kind: .systemLookup(name: name, expect: nil), scope: scope) }
        #expect(throws: CheckValidationError.notForScope) { try Self.connect("example.org") }
        let kind = try Self.named().kind
        #expect(throws: CheckValidationError.notForScope) { try CheckDefinition(kind: kind) }
        for host in [loopback, "::1", "::ffff:" + loopback] {
            #expect(throws: CheckValidationError.destinationNotAllowed) { try Self.connect(host) }
            #expect(throws: CheckValidationError.destinationNotAllowed) { try Self.query(resolver: host) }
            _ = try connectCheck(host)
        }
        let endpoint = try VPNEndpoint(host: "192.0.2.1", port: 443)
        #expect(throws: CheckValidationError.invalidName) {
            try CheckDefinition(kind: .resolvedConnect(endpoint, resolver: try address("192.0.2.53"), expect: nil), scope: scope)
        }
    }

    // MARK: Runs

    static func end(_ check: CheckDefinition, _ tunnel: FakeTunnel) async -> CheckRun.End {
        await CheckRun.end(of: check, sockets: tunnel, clock: ManualClock())
    }

    static func observation(_ end: CheckRun.End) throws -> CheckObservation {
        guard case .result(let result) = end else {
            Issue.record("skipped: \(end)")
            throw CancellationError()
        }
        return result.observation
    }

    @Test("a name's addresses come from the given resolver, and each is tried in turn")
    func resolved() async throws {
        let found = CheckObservation.addresses([try address("198.51.100.7"), try address("198.51.100.8")])
        let tunnel = FakeTunnel(answer: found, connections: ["198.51.100.7": .refused, "198.51.100.8": .connected])
        #expect(try Self.observation(await Self.end(try Self.named(), tunnel)) == .connected(try address("198.51.100.8")))
        #expect(tunnel.questions == ["git.work.example.com 198.51.100.53"])
        let refusing = FakeTunnel(answer: found, connections: ["198.51.100.7": .refused, "198.51.100.8": .refused])
        #expect(try Self.observation(await Self.end(try Self.named(.isRefused), refusing)) == .refused(candidates: 2))
        // A lookup that failed is what the run saw.
        #expect(try Self.observation(await Self.end(try Self.named(), FakeTunnel(answer: .nameNotFound))) == .nameNotFound)
    }

    @Test("an address that never leads into a VPN is never connected to; a good one beside it does not make a pass")
    func addressOutsideEveryVPN() async throws {
        for text in [loopback, "0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            let bad = try address(text), good = try address("198.51.100.7")
            for found in [[bad], [bad, good], [good, bad]] {
                let tunnel = FakeTunnel(answer: .addresses(found), connections: [text: .connected, "198.51.100.7": .connected])
                for check in [try Self.named(), try Self.named(.isRefused)] {
                    // A failure for a check that expects anything, so it is never hidden.
                    let seen = try Self.observation(await Self.end(check, tunnel))
                    #expect(seen == .incomplete, "\(text)")
                    #expect(check.verdict(for: seen) == .failed)
                }
                #expect(tunnel.connection.attemptCount == 0)
            }
        }
    }

    @Test("what the tunnel does not take is skipped, and an address it did not take leaves the rest incomplete")
    func noRoute() async throws {
        #expect(await Self.end(try Self.query(), FakeTunnel()) == .skipped(.noRoute))
        #expect(await Self.end(try Self.named(), FakeTunnel()) == .skipped(.noRoute))
        #expect(await Self.end(try Self.connect(), FakeTunnel(connections: ["192.0.2.1": .notSent])) == .skipped(.noRoute))
        let found = CheckObservation.addresses([try address("198.51.100.7"), try address("192.0.2.1")])
        let none = FakeTunnel(answer: found, connections: ["198.51.100.7": .notSent, "192.0.2.1": .notSent])
        #expect(await Self.end(try Self.named(), none) == .skipped(.noRoute))
        let some = FakeTunnel(answer: found, connections: ["198.51.100.7": .refused, "192.0.2.1": .notSent])
        #expect(try Self.observation(await Self.end(try Self.named(.isRefused), some)) == .incomplete)
    }

    @Test("an IPv6 address is skipped before any socket")
    func ipv6() async throws {
        let tunnel = FakeTunnel(answer: .noAddress, connections: ["2001:db8::1": .connected])
        #expect(await Self.end(try Self.connect("2001:db8::1"), tunnel) == .skipped(.ipv6))
        #expect(await Self.end(try Self.query(resolver: "2001:db8::53"), tunnel) == .skipped(.ipv6))
        #expect(tunnel.questions.isEmpty && tunnel.connection.attemptCount == 0)
    }

    @Test("an address in a network left out of the VPN is skipped before any socket, given, asked or found")
    func leftOut() async throws {
        var path = try Self.path()
        path.localNetworks = [try #require(IPPrefix(rawValue: "198.51.100.0/28")), try #require(IPPrefix(rawValue: "2001:db8::/32"))]
        let found = CheckObservation.addresses([try address("192.0.2.1"), try address("198.51.100.7")])
        // Every host would answer, so only the rule can keep a check from passing.
        let tunnel = FakeTunnel(answer: found, connections: ["192.0.2.1": .connected, "198.51.100.7": .connected, "198.51.100.16": .connected])
        let runner = Self.runner(tunnel)
        let inside = try Self.connect("198.51.100.7"), outside = try Self.connect("198.51.100.16"), resolver = try Self.query(resolver: "198.51.100.7")
        let named = try Self.named(), refused = try Self.named(.isRefused)
        await runner.use([inside, outside, resolver, named, refused])
        await runner.use(.usable(path), for: Self.profile)
        #expect(await runner.run(inside).skip == .localNetwork)
        #expect(await runner.tryOut(inside, trial: 1).skip == .localNetwork)
        #expect(await runner.run(resolver).skip == .localNetwork)
        #expect(tunnel.questions.isEmpty && tunnel.connection.attemptCount == 0)
        // One of the name's addresses is enough, whatever the check expects.
        #expect(await runner.run(named).skip == .localNetwork)
        #expect(await runner.run(refused).skip == .localNetwork)
        #expect(tunnel.questions.count == 2 && tunnel.connection.attemptCount == 0)
        // A check that only asks connects to nothing, so an answer from there is a result.
        let asking = try Self.query()
        await runner.use([inside, outside, resolver, named, refused, asking])
        #expect(try CheckRunnerTests.finished(await runner.run(asking)).observation == found)
        #expect(tunnel.connection.attemptCount == 0)
        // The first address behind the range is not in it.
        #expect(try CheckRunnerTests.finished(await runner.run(outside)).observation == .connected(address("198.51.100.16")))
        // Without the network the same check runs.
        path.localNetworks = []
        await runner.use(.usable(path), for: Self.profile)
        #expect(try CheckRunnerTests.finished(await runner.run(inside)).observation == .connected(address("198.51.100.7")))
        await runner.stop()
    }

    // MARK: Other programs' way

    /// The system's answers, by address; the last one is given again.
    final class Ways: @unchecked Sendable {
        private let lock = NSLock()
        private var answers: [String: [CheckRun.Way]]
        private var asked: [String] = []

        init(_ answers: [String: [CheckRun.Way]]) { self.answers = answers }

        var questions: [String] { lock.withLock { asked } }

        @Sendable func way(_ address: IPAddressLiteral) async -> CheckRun.Way {
            lock.withLock {
                asked.append(address.rawValue)
                guard let left = answers[address.rawValue], let next = left.first else { return .tunnel }
                if left.count > 1 { answers[address.rawValue] = Array(left.dropFirst()) }
                return next
            }
        }
    }

    static func end(_ check: CheckDefinition, _ tunnel: FakeTunnel, _ ways: Ways) async -> CheckRun.End {
        await CheckRun.end(of: check, sockets: tunnel, clock: ManualClock(), way: ways.way)
    }

    /// Every host would answer, so only the rule can keep a check from passing.
    static func willing() throws -> FakeTunnel {
        FakeTunnel(answer: .addresses([try address("192.0.2.1"), try address("198.51.100.7")]),
                   connections: ["192.0.2.1": .connected, "198.51.100.7": .connected])
    }

    @Test("an address that other programs reach another way is skipped before any socket, given, asked or found")
    func routedElsewhere() async throws {
        let other = ProfileID()
        for (way, reason) in [(CheckRun.Way.elsewhere(other), CheckSkip.routedElsewhere(other)), (.elsewhere(nil), .routedElsewhere(nil)),
                              (.unknown, .routeUnknown), (.none, .noRoute)] {
            let tunnel = try Self.willing()
            #expect(await Self.end(try Self.connect(), tunnel, Ways(["192.0.2.1": [way]])) == .skipped(reason))
            #expect(await Self.end(try Self.query(), tunnel, Ways(["198.51.100.53": [way]])) == .skipped(reason))
            #expect(await Self.end(try Self.named(), tunnel, Ways(["198.51.100.53": [way]])) == .skipped(reason))
            #expect(tunnel.questions.isEmpty && tunnel.connection.attemptCount == 0)
        }
        // One of the name's addresses is enough, also the last, whatever the check expects.
        for check in [try Self.named(), try Self.named(.isRefused)] {
            let tunnel = try Self.willing()
            #expect(await Self.end(check, tunnel, Ways(["198.51.100.7": [.elsewhere(nil)]])) == .skipped(.routedElsewhere(nil)))
            #expect(tunnel.questions.count == 1 && tunnel.connection.attemptCount == 0)
        }
    }

    @Test("an address that no program can reach gets no socket, and the rest is incomplete")
    func noWay() async throws {
        let found = CheckObservation.addresses([try address("198.51.100.7"), try address("192.0.2.1")])
        let tunnel = FakeTunnel(answer: found, connections: ["198.51.100.7": .connected, "192.0.2.1": .refused])
        #expect(try Self.observation(await Self.end(try Self.named(), tunnel, Ways(["198.51.100.7": [.none]]))) == .incomplete)
        #expect(tunnel.connection.attemptCount == 1)
    }

    @Test("what was seen is dropped when the way has changed since, for every step")
    func wayChanges() async throws {
        let tunnel = try Self.willing(), moved = CheckRun.Way.elsewhere(nil)
        #expect(await Self.end(try Self.connect(), tunnel, Ways(["192.0.2.1": [.tunnel, moved]])) == .skipped(.routedElsewhere(nil)))
        #expect(tunnel.connection.attemptCount == 1)
        #expect(await Self.end(try Self.query(), tunnel, Ways(["198.51.100.53": [.tunnel, moved]])) == .skipped(.routedElsewhere(nil)))
        #expect(tunnel.questions.count == 1)
        #expect(await Self.end(try Self.query(), tunnel, Ways(["198.51.100.53": [.tunnel, .unknown]])) == .skipped(.routeUnknown))
        #expect(await Self.end(try Self.query(), tunnel, Ways(["198.51.100.53": [.tunnel, .none]])) == .skipped(.noRoute))
        // A failure is dropped as well.
        let failing = FakeTunnel(connections: ["192.0.2.1": .failed])
        #expect(await Self.end(try Self.connect(), failing, Ways(["192.0.2.1": [.tunnel, moved]])) == .skipped(.routedElsewhere(nil)))
        let ways = Ways([:])
        #expect(try Self.observation(await Self.end(try Self.connect(), tunnel, ways)) == .connected(try address("192.0.2.1")))
        #expect(ways.questions == ["192.0.2.1", "192.0.2.1"])
        // The first address of the name connects; the other one moves meanwhile.
        let named = try Self.willing()
        #expect(await Self.end(try Self.named(), named, Ways(["198.51.100.7": [.tunnel, moved]])) == .skipped(.routedElsewhere(nil)))
        #expect(named.connection.attemptCount == 1)
        // The first one refuses, and the other one has moved before its turn.
        let found = CheckObservation.addresses([try address("192.0.2.1"), try address("198.51.100.7")])
        let refusing = FakeTunnel(answer: found, connections: ["192.0.2.1": .refused, "198.51.100.7": .connected])
        #expect(await Self.end(try Self.named(), refusing, Ways(["198.51.100.7": [.tunnel, moved]])) == .skipped(.routedElsewhere(nil)))
        #expect(refusing.connection.attemptCount == 1)
        // The first one moves while the system is asked about the other one.
        let unused = try Self.willing()
        #expect(await Self.end(try Self.named(), unused, Ways(["192.0.2.1": [.tunnel, moved]])) == .skipped(.routedElsewhere(nil)))
        #expect(unused.connection.attemptCount == 0)
        // An address without a way was not tried, and has one at the end.
        #expect(await Self.end(try Self.named(), try Self.willing(), Ways(["198.51.100.7": [.none, .tunnel]])) == .skipped(.noRoute))
    }

    /// It comes after the deadline too, and each question can wait for a second.
    @Test("the last questions about a name's addresses are asked at the same time")
    func lastWaysTogether() async throws {
        let tunnel = try Self.willing(), open = OSAllocatedUnfairLock(initialState: 0)
        let end = await CheckRun.end(of: try Self.named(), sockets: tunnel, clock: ManualClock(), way: { _ in
            guard tunnel.connection.attemptCount > 0 else { return .tunnel }
            open.withLock { $0 += 1 }
            let start = ContinuousClock.now
            // Neither is answered before the other one is asked.
            while open.withLock({ $0 }) < 2 {
                guard ContinuousClock.now - start < .seconds(20) else { return .unknown }
                try? await Task.sleep(for: .milliseconds(2))
            }
            return .tunnel
        })
        #expect(try Self.observation(end) == .connected(try address("192.0.2.1")))
    }

    @Test("nothing is sent when the question about the way took the rest of the time, and an answer in time counts however long the second one takes")
    func waysTakeTime() async throws {
        for check in [try Self.connect(), try Self.query()] {
            for number in 1...2 {
                let tunnel = try Self.willing(), clock = ManualClock(), asked = OSAllocatedUnfairLock(initialState: 0)
                let end = await CheckRun.end(of: check, sockets: tunnel, clock: clock, way: { _ in
                    let count = asked.withLock { count in
                        count += 1
                        return count
                    }
                    if count == number { clock.advance(by: .seconds(60)) }
                    return .tunnel
                })
                let seen = try Self.observation(end)
                if number == 1 {
                    #expect(seen == .timedOut && tunnel.questions.isEmpty && tunnel.connection.attemptCount == 0)
                } else {
                    #expect(seen != .timedOut && tunnel.questions.count + tunnel.connection.attemptCount == 1)
                }
            }
        }
    }

    @Test("the runner compares the system's interface with the tunnel, and names another VPN only when the interface is surely its tunnel")
    func comparison() async throws {
        let tunnel = try Self.willing(), path = try Self.path(), check = try Self.connect()
        let answer = OSAllocatedUnfairLock(initialState: SystemRoute.interface(path.interfaceIndex))
        let runner = Self.runner(tunnel, route: { _ in answer.withLock { $0 } })
        await runner.use([check])
        await runner.use(.usable(path), for: Self.profile)
        #expect(try CheckRunnerTests.finished(await runner.run(check)).verdict == .pass)
        var trial: UInt64 = 0
        for (route, reason) in [(SystemRoute.interface(.max), CheckSkip.routedElsewhere(nil)), (.none, .noRoute), (.unknown, .routeUnknown)] {
            answer.withLock { $0 = route }
            #expect(await runner.run(check).skip == reason)
            trial += 1
            #expect(await runner.tryOut(check, trial: trial).skip == reason)
        }
        #expect(tunnel.connection.attemptCount == 1)

        let states = TunnelStates(), (first, second, third) = (ProfileID(), ProfileID(), ProfileID()), index = path.interfaceIndex
        states.set(.usable(path), for: first)
        #expect(states.owner(ofInterface: index, besides: first) == nil)
        #expect(states.owner(ofInterface: index, besides: second) == first)
        #expect(states.owner(ofInterface: .max, besides: second) == nil)
        states.set(.usable(path), for: third)
        #expect(states.owner(ofInterface: index, besides: second) == nil)
        states.set(.unavailable(.notReady), for: first)
        states.set(.unavailable(.notReady), for: third)
        #expect(states.owner(ofInterface: index, besides: second) == nil)
    }

    @Test("the app's own runner asks the real system, so nothing is sent through an interface that has no way to the address")
    func realRunner() async throws {
        let runner = CheckRunner(clock: ManualClock()), check = try Self.connect()
        // The check's own limit never comes with this clock, so a connection
        // that is opened by mistake and hangs is ended here.
        let watchdog = Task {
            do { try await Task.sleep(for: .seconds(120)) } catch { return }
            await runner.stop()
        }
        defer { watchdog.cancel() }
        await runner.use([check])
        await runner.use(.usable(try Self.path()), for: Self.profile)
        // The way to this documentation address is not loopback, on any Mac.
        // A busy Mac may not answer in time, and then the check asks again.
        var outcome = await runner.run(check)
        for _ in 0..<20 where outcome.skip == .routeUnknown { outcome = await runner.run(check) }
        #expect([CheckSkip.routedElsewhere(nil), .noRoute].contains(outcome.skip), "\(outcome)")
        #expect(await Self.way(to: try address(loopback)) == .interface(try Self.path().interfaceIndex))
        #expect(await RouteQuestion.ask(try address("::1")) == .unknown)
        await runner.stop()
    }

    /// Asks macOS itself and sends nothing. The places in the header are written
    /// by hand, and this notices a wrong one.
    @Test("macOS names the loopback interface for the loopback address")
    func routeOfThisMac() async throws {
        #expect(await Self.way(to: try address(loopback)) == .interface(if_nametoindex("lo0")))
    }

    @Test("only the answer to the same question of this program counts")
    func routeAnswers() throws {
        typealias Header = RouteQuestion.Header
        let question = RouteQuestion.question(for: try address("192.0.2.1"), sequence: 7)
        // It asks and changes nothing: RTM_GET for one address, and nothing else is set.
        var header = [UInt8](repeating: 0, count: Header.size)
        header[0] = 108
        header[Header.version] = UInt8(RTM_VERSION)
        header[Header.type] = UInt8(RTM_GET)
        header[Header.addresses] = UInt8(RTA_DST)
        header[Header.sequence] = 7
        #expect(Array(question.prefix(Header.size)) == header)
        #expect(question.count == Header.size + 16 && question[0] == 108 && question.suffix(16) == [16, 2, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0])
        func answer(_ change: (inout [UInt8]) -> Void = { _ in }) -> SystemRoute? {
            var message = question
            (message[Header.index], message[Header.process]) = (21, 9)
            change(&message)
            return RouteQuestion.route(in: message, process: 9, sequence: 7)
        }
        #expect(answer() == .interface(21))
        #expect(answer { $0[Header.sequence] = 8 } == nil && answer { $0[Header.process] = 8 } == nil)
        #expect(answer { $0[Header.type] = 1 } == nil && answer { $0[Header.version] = 6 } == nil && answer { $0.removeLast(17) } == nil)
        #expect(answer { $0.removeLast() } == nil && answer { $0.append(0) } == nil)
        #expect(answer { $0[Header.error] = UInt8(ESRCH) } == SystemRoute.none && answer { $0[Header.error] = UInt8(EPERM) } == .unknown)
        #expect(answer { $0[Header.index] = 0 } == .unknown)
        // A route that only drops packets leads nowhere.
        #expect(answer { $0[Header.flags] = 0x8 } == SystemRoute.none && answer { $0[Header.flags + 1] = 0x10 } == SystemRoute.none)
    }

    // MARK: Runner

    @Test("without a usable tunnel nothing starts, saved or tried out, and the reason is the caller's")
    func unavailable() async throws {
        let (tunnel, transport) = (FakeTunnel(), FakeTransport())
        let runner = Self.runner(tunnel, transport)
        let check = try Self.connect()
        await runner.use([check])
        #expect(await runner.run(check).skip == .notConnected)
        await runner.use(.unavailable(.notReady), for: Self.profile)
        #expect(await runner.run(check).skip == .notReady)
        #expect(await runner.tryOut(check, trial: 1).skip == .notReady)
        // Another VPN's tunnel is of no use to it.
        await runner.use(.usable(try Self.path()), for: ProfileID())
        #expect(await runner.run(check).skip == .notReady)
        #expect(tunnel.used.isEmpty && transport.attemptCount == 0)
    }

    @Test("saved, all and tried out runs use the profile's tunnel, and results name its period")
    func usable() async throws {
        let (tunnel, transport) = (FakeTunnel(connections: ["192.0.2.1": .connected]), FakeTransport())
        let runner = Self.runner(tunnel, transport)
        let (check, path) = (try Self.connect(), try Self.path())
        await runner.use([check])
        await runner.use(.usable(path), for: Self.profile)
        let results = [await runner.run(check), await CheckRunnerTests.all(runner, [check])[0], await runner.tryOut(check, trial: 1)]
        for outcome in results { #expect(try CheckRunnerTests.finished(outcome).period == path.period) }
        #expect(tunnel.used.map(\.path) == [path, path, path])
        #expect(transport.attemptCount == 0)
    }

    @Test("the end of a period skips what runs and waits, and a late answer changes nothing", arguments: [true, false])
    func periodEnds(isReplaced: Bool) async throws {
        let tunnel = FakeTunnel(isSlowToStop: true)
        let own = FakeTransport()
        let runner = Self.runner(tunnel, own)
        let checks = try (1...5).map { try Self.connect("192.0.2.\($0)") }
        let other = try connectCheck()
        await runner.use(checks + [other])
        await runner.use(.usable(try Self.path()), for: Self.profile)
        let all = Task { await CheckRunnerTests.all(runner, checks) }
        await CheckRunnerTests.reach(4, 1, runner)
        while tunnel.connection.running.count < 4 { await Task.yield() }
        // This Mac's check waits for a place and is not touched.
        let mine = CheckRunnerTests.start(runner, other)
        await CheckRunnerTests.reach(4, 2, runner)
        let next = try Self.path()
        await runner.use(isReplaced ? .usable(next) : .unavailable(.notConnected), for: Self.profile)
        #expect(await all.value.map(\.skip) == Array(repeating: isReplaced ? .notReady : .notConnected, count: 5))
        #expect(tunnel.used.allSatisfy { !$0.whileCurrent {} })
        for number in 1...4 { tunnel.connection.answer("192.0.2.\(number)", .connected) }
        while own.running.isEmpty { await Task.yield() }
        own.answer("192.0.2.1", .connected)
        #expect(try CheckRunnerTests.finished(await mine.value).period == nil)
        guard isReplaced else { return }
        // The new period has runs of its own.
        let again = CheckRunnerTests.start(runner, checks[0])
        while tunnel.connection.running.isEmpty { await Task.yield() }
        tunnel.connection.answer("192.0.2.1", .connected)
        #expect(try CheckRunnerTests.finished(await again.value).period == next.period)
    }

    @Test("a request for another period does not run, and does not join a run")
    func pinned() async throws {
        let check = try Self.connect(), path = try Self.path(), tunnel = FakeTunnel(connections: ["192.0.2.1": .connected])
        let runner = Self.runner(tunnel)
        await runner.use([check])
        await runner.use(.usable(path), for: Self.profile)
        #expect(await runner.run(check, in: TunnelPath.Period()).skip == .notReady)
        for await (_, outcome) in await runner.runAll([check], in: [Self.profile: TunnelPath.Period()]) { #expect(outcome.skip == .notReady) }
        #expect(await runner.tryOut(check, trial: 1, in: TunnelPath.Period()).skip == .notReady)
        #expect(await runner.run(check, in: path.period).skip == nil)
    }

    @Test("a run that ends right after a break has no result")
    func brokenWhileRunning() async throws {
        let check = try Self.connect(), path = try Self.path(), tunnel = FakeTunnel(isSlowToStop: true)
        let runner = Self.runner(tunnel)
        await runner.use([check])
        await runner.use(.usable(path), for: Self.profile)
        let run = Task { await runner.run(check) }
        while tunnel.connection.running.isEmpty { await Task.yield() }
        #expect(runner.isCurrent(path, of: Self.profile))
        _ = runner.endPeriod(of: Self.profile)
        #expect(!runner.isCurrent(path, of: Self.profile))
        tunnel.connection.answer("192.0.2.1", .connected)
        #expect(await run.value.skip == .notReady)
    }

    @Test("a break ends the period at once, and an older usable state does not bring it back")
    func broken() async throws {
        let check = try Self.connect(), path = try Self.path(), tunnel = FakeTunnel(connections: ["192.0.2.1": .connected])
        let runner = Self.runner(tunnel)
        await runner.use([check])
        await runner.use(.usable(path), for: Self.profile)
        #expect(runner.endPeriod(of: Self.profile) == 1)
        #expect(await runner.run(check).skip == .notReady)
        await runner.use(.usable(path), for: Self.profile, breaks: 0)
        #expect(await runner.run(check).skip == .notReady)
        await runner.use(.usable(path), for: Self.profile, breaks: runner.breaks(of: Self.profile))
        #expect(await runner.run(check).skip == nil)
    }

    @Test("a period cannot end while a socket is bound and used for the first time")
    func revocation() async throws {
        let states = TunnelStates()
        let path = try Self.path()
        states.set(.usable(path), for: Self.profile)
        let isEnded = OSAllocatedUnfairLock(initialState: false)
        let ender = AsyncStream.makeStream(of: Void.self)
        let isUsed = states.whileCurrent(path, of: Self.profile) {
            Thread.detachNewThread {
                states.set(.unavailable(.notConnected), for: Self.profile)
                isEnded.withLock { $0 = true }
                ender.continuation.yield()
            }
            // Long enough for the thread to get to the lock. Without the lock
            // it would end the period now.
            usleep(50_000)
            #expect(!isEnded.withLock { $0 })
        }
        #expect(isUsed)
        for await _ in ender.stream { break }
        #expect(!states.whileCurrent(path, of: Self.profile) { Issue.record("used after its end") })
    }

    // MARK: Real sockets

    static func sockets(port: UInt16 = 53, isCurrent: Bool = true) throws -> TunnelSockets {
        let binding = TunnelBinding(path: try path()) { use in
            if isCurrent { use() }
            return isCurrent
        }
        return TunnelSockets(binding: binding, resolverPort: port)
    }

    @Test("bound to an interface, a socket reaches what is on it")
    func bound() async throws {
        let listener = try LocalSocket(type: SOCK_STREAM)
        #expect(listen(listener.descriptor, 1) == 0)
        #expect(await (try Self.sockets()).connect(to: try address(loopback), port: listener.port) == .connected)
        let responder = try LocalResponder { [SystemCheckTransportTests.good($0)] }
        let seen = await (try Self.sockets(port: responder.port)).query(try DNSMessageTests.query(), resolver: try address(loopback))
        #expect(try seen == SystemCheckTransportTests.found())
    }

    @Test("the socket is bound to the interface's number")
    func bindsToIndex() throws {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(descriptor) }
        let path = try Self.path()
        #expect(TunnelBinding(path: path) { _ in true }.bind(descriptor, family: AF_INET))
        var index: UInt32 = 0
        var length = socklen_t(MemoryLayout<UInt32>.size)
        #expect(getsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index, &length) == 0)
        #expect(index == path.interfaceIndex && index == if_nametoindex("lo0"))
    }

    @Test("a period that is over, and IPv6, open nothing")
    func refusedBinding() async throws {
        let listener = try LocalSocket(type: SOCK_STREAM)
        #expect(listen(listener.descriptor, 1) == 0)
        let over = try Self.sockets(port: listener.port, isCurrent: false)
        #expect(await over.connect(to: try address(loopback), port: listener.port) == .notSent)
        #expect(await over.query(try DNSMessageTests.query(), resolver: try address(loopback)) == .notSent)
        #expect(await (try Self.sockets()).connect(to: try address("::1"), port: listener.port) == .notSent)
        #expect(TunnelPath(interfaceName: "zeo-none") == nil)
    }

    @Test("a socket says that it was used only when it was bound, also when nothing was sent")
    func saysItWasUsed() async throws {
        let path = try Self.path(), bound = OSAllocatedUnfairLock(initialState: [UInt32]()), asked = OSAllocatedUnfairLock(initialState: 0)
        var binding = TunnelBinding(path: path) { use in
            asked.withLock { $0 += 1 }
            use()
            return true
        }
        binding.didUse = { descriptor in
            var index: UInt32 = 0
            var length = socklen_t(MemoryLayout<UInt32>.size)
            _ = getsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index, &length)
            let seen = index
            bound.withLock { $0.append(seen) }
        }
        let query = try DNSMessageTests.query()
        // The binding is refused for this family, so the first use must not follow.
        let sockets = TunnelSockets(binding: binding, resolverPort: 53)
        #expect(await sockets.connect(to: try address("::1"), port: 443) == .notSent)
        #expect(await sockets.query(query, resolver: try address("::1")) == .notSent)
        #expect(asked.withLock { $0 } == 2 && bound.withLock { $0 }.isEmpty)
        // Bound to loopback, this address has no way: used, and nothing sent.
        #expect(await sockets.connect(to: try address("192.0.2.1"), port: 443) == .notSent)
        #expect(bound.withLock { $0 } == [path.interfaceIndex])
        let listener = try LocalSocket(type: SOCK_STREAM), responder = try LocalResponder { [SystemCheckTransportTests.good($0)] }
        #expect(listen(listener.descriptor, 1) == 0)
        #expect(await sockets.connect(to: try address(loopback), port: listener.port) == .connected)
        _ = await TunnelSockets(binding: binding, resolverPort: responder.port).query(query, resolver: try address(loopback))
        #expect(bound.withLock { $0 } == [path.interfaceIndex, path.interfaceIndex, path.interfaceIndex])
    }
}
