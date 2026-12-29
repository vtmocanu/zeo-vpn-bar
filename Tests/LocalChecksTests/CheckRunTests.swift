import Testing
import VPNCore
@testable import LocalChecks

/// What a run says about what it saw, with a network the test controls.
@Suite("Check run", .timeLimit(.minutes(1)))
struct CheckRunTests {
    static func run(_ check: CheckDefinition, _ transport: FakeTransport) async -> CheckResult {
        await CheckRun.result(of: check, transport: transport, clock: ManualClock())
    }

    static func name(_ expect: CheckDefinition.ConnectExpectation? = .isRefused) throws -> CheckDefinition {
        try connectCheck("host.example.com", expect: expect)
    }

    @Test("an address is tried once, and its outcome decides", arguments: [
        (ConnectOutcome.connected, CheckVerdict.pass, CheckVerdict.failed),
        (.refused, .failed, .pass), (.failed, .failed, .failed),
    ])
    func address(outcome: ConnectOutcome, connects: CheckVerdict, isRefused: CheckVerdict) async throws {
        let transport = FakeTransport(answers: ["192.0.2.1": outcome])
        #expect(await Self.run(try connectCheck(expect: .connects), transport).verdict == connects)
        #expect(await Self.run(try connectCheck(expect: .isRefused), transport).verdict == isRefused)
        #expect(await Self.run(try connectCheck(expect: nil), transport).verdict == nil)
    }

    @Test("the first address that connects ends the run")
    func firstConnects() async throws {
        let transport = FakeTransport(answers: ["192.0.2.1": .refused, "192.0.2.2": .connected])
        transport.lookup.set(["192.0.2.1", "192.0.2.2", "192.0.2.3"], .open)
        let result = await Self.run(try Self.name(.connects), transport)
        #expect(result.observation == .connected(try LocalChecksTests.address("192.0.2.2")))
        #expect(transport.lookup.timesFinished == 1)
    }

    @Test("refused needs a settled lookup, and every address of it to refuse")
    func refusedByAll() async throws {
        func observe(_ texts: [String], _ state: LookupProgress.State, _ answers: [String: ConnectOutcome]) async throws -> CheckObservation {
            let transport = FakeTransport(answers: answers)
            transport.lookup.set(texts, state)
            return await Self.run(try Self.name(), transport).observation
        }
        let both: [String: ConnectOutcome] = ["192.0.2.1": .refused, "192.0.2.2": .refused]
        #expect(try await observe(["192.0.2.1", "192.0.2.2"], .settled, both) == .refused(candidates: 2))
        #expect(try await observe(["192.0.2.1", "192.0.2.2"], .failed, both) == .incomplete)
        #expect(try await observe(["192.0.2.1", "192.0.2.2"], .settled, ["192.0.2.1": .refused, "192.0.2.2": .failed]) == .notConnected)
        // An address no check may go to is not tried, so not all refused.
        #expect(try await observe(["192.0.2.1", "224.0.0.1"], .settled, both) == .incomplete)
        #expect(try await observe(["::ffff:0.0.0.0"], .settled, [:]) == .incomplete)
    }

    @Test("an address that arrives while others are tried is tried too")
    func lateAddress() async throws {
        let transport = FakeTransport(answers: ["192.0.2.2": .connected])
        transport.lookup.set(["192.0.2.1"], .open)
        let check = try Self.name()
        async let result = Self.run(check, transport)
        var started = transport.started.makeAsyncIterator()
        _ = await started.next()
        transport.lookup.set(["192.0.2.1", "192.0.2.2"], .settled)
        transport.answer("192.0.2.1", .refused)
        #expect(await result.observation == .connected(try LocalChecksTests.address("192.0.2.2")))
    }

    @Test("at most eight addresses are tried, and a ninth leaves the run incomplete")
    func candidateLimit() async throws {
        let texts = (1...9).map { "192.0.2.\($0)" }
        let answers = Dictionary(uniqueKeysWithValues: texts.map { ($0, ConnectOutcome.refused) })
        let eight = FakeTransport(answers: answers)
        eight.lookup.set(Array(texts.prefix(8)), .settled)
        #expect(await Self.run(try Self.name(), eight).observation == .refused(candidates: 8))
        let nine = FakeTransport(answers: answers)
        nine.lookup.set(texts, .settled)
        #expect(await Self.run(try Self.name(), nine).observation == .incomplete)
    }

    @Test("a name without an address says which way it had none")
    func noAddress() async throws {
        for (state, isUnknown, expected) in [
            (LookupProgress.State.settled, false, CheckObservation.noAddress), (.settled, true, .nameNotFound), (.failed, false, .lookupFailed),
        ] {
            for check in [try Self.name(), try CheckDefinition(kind: .systemLookup(name: try CheckDefinition.name("host.example.com"), expect: .anyAddress))] {
                let transport = FakeTransport()
                transport.lookup.set([], state, nameNotFound: isUnknown)
                let result = await Self.run(check, transport)
                #expect(result.observation == expected)
                #expect(result.verdict == .failed)
            }
        }
    }

    @Test("one deadline covers the lookup and every address")
    func deadline() async throws {
        let (transport, clock) = (FakeTransport(answers: ["192.0.2.1": .refused]), ManualClock())
        transport.lookup.set(["192.0.2.1", "192.0.2.2"], .settled)
        let check = try Self.name()
        async let result = CheckRun.result(of: check, transport: transport, clock: clock)
        var started = transport.started.makeAsyncIterator()
        _ = await started.next()
        _ = await started.next()
        while clock.pendingSleepers == 0 { await Task.yield() }
        clock.advance(by: .seconds(3))
        #expect(await result.observation == .timedOut)
        #expect(await result.verdict == .failed)
        #expect(await result.elapsed == .seconds(3))
        #expect(transport.running.isEmpty)
    }

    static func lookUp(_ expect: CheckDefinition.LookupExpectation?) throws -> CheckDefinition {
        try CheckDefinition(kind: .systemLookup(name: try CheckDefinition.name("host.example.com"), expect: expect))
    }

    @Test("a lookup that is cut off passes only on an address it had that meets the expectation", arguments: [
        ("198.51.100.0/24", CheckVerdict.pass), ("203.0.113.0/24", .failed),
    ])
    func cutOffLookup(prefix: String, verdict: CheckVerdict) async throws {
        let (transport, clock) = (FakeTransport(), ManualClock())
        transport.lookup.set(["198.51.100.7"], .open)
        let check = try Self.lookUp(.addressWithin(try CheckDefinition.prefix(prefix)))
        async let result = CheckRun.result(of: check, transport: transport, clock: clock)
        await transport.lookup.isRead(upTo: 1)
        while clock.pendingSleepers == 0 { await Task.yield() }
        clock.advance(by: .seconds(3))
        #expect(await result.verdict == verdict)
        #expect(await result.observation == (verdict == .pass ? .addresses([try LocalChecksTests.address("198.51.100.7")]) : .timedOut))
        #expect(transport.lookup.timesFinished == 1)
    }

    @Test("a success that comes after the deadline is a timeout, for a connection and for a lookup")
    func lateSuccess() async throws {
        let (slow, clock) = (FakeTransport(isSlowToStop: true), ManualClock())
        let connect = try connectCheck()
        async let connected = CheckRun.result(of: connect, transport: slow, clock: clock)
        while slow.running.isEmpty || clock.pendingSleepers == 0 { await Task.yield() }
        clock.advance(by: .seconds(3))
        var cancelled = slow.cancelled.makeAsyncIterator()
        _ = await cancelled.next()
        slow.answer("192.0.2.1", .connected)
        #expect(await connected.observation == .timedOut)
        #expect(await connected.verdict == .failed)

        let (transport, other) = (FakeTransport(), ManualClock())
        let lookUp = try Self.lookUp(.anyAddress)
        async let found = CheckRun.result(of: lookUp, transport: transport, clock: other)
        await transport.lookup.isRead(upTo: 0)
        while other.pendingSleepers == 0 { await Task.yield() }
        other.advance(by: .seconds(3))
        transport.lookup.set(["198.51.100.7"], .settled)
        #expect(await found.observation == .timedOut)
    }

    @Test("no address is tried after the deadline, also when the run was not stopped yet")
    func nothingStartsLate() async throws {
        let (transport, clock) = (FakeTransport(answers: ["192.0.2.2": .refused], isSlowToStop: true), ManualClock())
        transport.lookup.set(["192.0.2.1", "192.0.2.2"], .settled)
        let check = try Self.name()
        async let result = CheckRun.result(of: check, transport: transport, clock: clock)
        while transport.running.isEmpty || clock.pendingSleepers == 0 { await Task.yield() }
        clock.advance(by: .seconds(3))
        transport.answer("192.0.2.1", .refused)
        #expect(await result.observation == .timedOut)
        #expect(transport.attemptCount == 1)
        #expect(transport.lookup.timesFinished == 1)
    }

    @Test("an address that arrives just before the lookup is ended counts")
    func lastAddress() async throws {
        let transport = FakeTransport()
        transport.lookup.set(["203.0.113.1"], .settled)
        transport.lookup.addAtFinish("198.51.100.7")
        let check = try Self.lookUp(.addressWithin(try CheckDefinition.prefix("198.51.100.0/24")))
        #expect(await Self.run(check, transport).verdict == .pass)
    }

    @Test("a lookup with a failed half passes on what it found, and is otherwise incomplete")
    func halfFailedLookup() async throws {
        func observe(_ expect: CheckDefinition.LookupExpectation?) async throws -> CheckObservation {
            let transport = FakeTransport()
            transport.lookup.set(["198.51.100.7"], .failed)
            return await Self.run(try Self.lookUp(expect), transport).observation
        }
        let found = CheckObservation.addresses([try LocalChecksTests.address("198.51.100.7")])
        #expect(try await observe(.anyAddress) == found)
        #expect(try await observe(.addressWithin(try CheckDefinition.prefix("203.0.113.0/24"))) == .incomplete)
        #expect(try await observe(nil) == .incomplete)
    }
}
