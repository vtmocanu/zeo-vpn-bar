import Testing
import VPNCore
@testable import LocalChecks

/// The runner's limits, and that a result never passes for another version's.
@Suite("Check runner", .timeLimit(.minutes(1)))
struct CheckRunnerTests {
    static func host(_ number: Int) -> String { "192.0.2.\(number)" }

    /// Waits for the runner to reach a load; the suite's limit ends a wait in vain.
    static func reach(_ active: Int, _ queued: Int, _ runner: CheckRunner) async {
        while await runner.load != (active, queued) { await Task.yield() }
    }

    static func finished(_ outcome: CheckRunOutcome) throws -> CheckResult {
        guard case .finished(let result) = outcome else {
            Issue.record("no result: \(outcome)")
            throw CancellationError()
        }
        return result
    }

    static func start(_ runner: CheckRunner, _ check: CheckDefinition) -> Task<CheckRunOutcome, Never> {
        Task { await runner.run(check.id, revision: check.revision) }
    }

    @Test("run all runs the whole list in order, four at a time, and a second one joins it")
    func runAll() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let checks = try (1...16).map { try connectCheck(Self.host($0)) }
        await runner.use(checks)
        let requests = [Task { await runner.runAll() }, Task { await runner.runAll() }]
        while await runner.waiting(for: checks[15].id) < 2 { await Task.yield() }
        #expect(await runner.load == (4, 12))
        var started = transport.started.makeAsyncIterator()
        // The first four start together, in any order; nothing is answered
        // before all of them have started.
        var first: Set<String> = []
        for _ in 1...4 { first.insert(try #require(await started.next()).rawValue) }
        #expect(first == Set((1...4).map(Self.host)))
        // Each place that becomes free goes to the next one of the list. Only
        // what runs is answered, so a wrong order fails and does not hang.
        for number in 5...16 {
            transport.answer(try #require(transport.running.first).rawValue, .connected)
            #expect(await started.next()?.rawValue == Self.host(number))
            #expect(transport.running.count == 4)
        }
        for address in transport.running { transport.answer(address.rawValue, .connected) }
        for request in requests {
            #expect(try await request.value.map(Self.finished).map(\.id) == checks.map(\.id))
        }
        #expect(await runner.load == (0, 0))
    }

    @Test("requests for one check share its run, sixteen at most")
    func join() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let check = try connectCheck()
        await runner.use([check])
        let requests = (1...16).map { _ in Self.start(runner, check) }
        while await runner.waiting(for: check.id) < 16 { await Task.yield() }
        #expect(await Self.start(runner, check).value == .busy)
        #expect(await runner.load == (1, 0))
        while transport.running.isEmpty { await Task.yield() }
        #expect(transport.running.count == 1)
        transport.answer(Self.host(1), .connected)
        for request in requests { #expect(try Self.finished(await request.value).verdict == .pass) }
    }

    @Test("a list over the limit or with an ID twice is not taken")
    func invalidList() async throws {
        let runner = CheckRunner(transport: FakeTransport(), clock: ManualClock())
        let check = try connectCheck()
        await runner.use([check, try connectCheck(Self.host(2), id: check.id)])
        #expect(await runner.runAll().isEmpty)
        await runner.use(try (1...17).map { try connectCheck(Self.host($0)) })
        #expect(await runner.runAll().isEmpty)
    }

    @Test("an edit back to the old content never shows the old run's result")
    func editBack() async throws {
        let transport = FakeTransport(isSlowToStop: true)
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let first = try connectCheck()
        let edited = try connectCheck(Self.host(2), id: first.id)
        let restored = try connectCheck(id: first.id)
        #expect(first.kind == restored.kind && first.revision != restored.revision)

        await runner.use([first])
        let one = Self.start(runner, first)
        await Self.reach(1, 0, runner)
        await runner.use([edited])
        #expect(await one.value == .cancelled)
        let two = Self.start(runner, edited)
        // The old attempt has not stopped, so its place is still taken.
        await Self.reach(1, 1, runner)
        await runner.use([restored])
        #expect(await two.value == .cancelled)
        let three = Self.start(runner, restored)
        await Self.reach(1, 1, runner)
        while transport.running.isEmpty { await Task.yield() }
        transport.answer(Self.host(1), .connected)
        var started = transport.started.makeAsyncIterator()
        _ = await started.next()
        _ = await started.next()
        transport.answer(Self.host(1), .refused)
        let result = try Self.finished(await three.value)
        #expect(result.revision == restored.revision)
        #expect(result.observation == .refused(candidates: 1))
    }

    @Test("a delayed request for an older version does not touch the newer run")
    func staleRequest() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let old = try connectCheck()
        let new = try connectCheck(Self.host(2), id: old.id)
        await runner.use([new])
        let running = Self.start(runner, new)
        await Self.reach(1, 0, runner)
        #expect(await Self.start(runner, old).value == .cancelled)
        while transport.running.isEmpty { await Task.yield() }
        transport.answer(Self.host(2), .connected)
        #expect(try Self.finished(await running.value).revision == new.revision)
    }

    @Test("a revision that turns up under another ID keeps no run alive")
    func movedRevision() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let old = try connectCheck()
        await runner.use([old])
        let running = Self.start(runner, old)
        await Self.reach(1, 0, runner)
        await runner.use([try CheckDefinition(id: CheckID(), revision: old.revision, kind: old.kind)])
        #expect(await running.value == .cancelled)
        await Self.reach(0, 0, runner)
    }

    @Test("a removed check gives no result, and the same check added again runs afresh")
    func removal() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let check = try connectCheck()
        await runner.use([check])
        let removed = Self.start(runner, check)
        await Self.reach(1, 0, runner)
        await runner.use([])
        #expect(await removed.value == .cancelled)
        #expect(await Self.start(runner, check).value == .cancelled)
        await Self.reach(0, 0, runner)
        await runner.use([check])
        let again = Self.start(runner, check)
        while transport.running.isEmpty { await Task.yield() }
        transport.answer(Self.host(1), .connected)
        #expect(try Self.finished(await again.value).verdict == .pass)
    }

    @Test("a place is free only once the transport has stopped")
    func slowToStop() async throws {
        let transport = FakeTransport(isSlowToStop: true)
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let checks = try (1...5).map { try connectCheck(Self.host($0)) }
        await runner.use(checks)
        let all = Task { await runner.runAll() }
        await Self.reach(4, 1, runner)
        while transport.running.count < 4 { await Task.yield() }
        await runner.use(Array(checks.dropFirst()))
        #expect(await runner.load == (4, 1))
        transport.answer(Self.host(1), .interrupted)
        await Self.reach(4, 0, runner)
        await runner.use([])
        #expect(await all.value == Array(repeating: .cancelled, count: 5))
        #expect(await runner.load == (4, 0))
        while transport.running.count < 4 { await Task.yield() }
        for number in 2...5 { transport.answer(Self.host(number), .interrupted) }
        await Self.reach(0, 0, runner)
    }

    @Test("a resolver check asks for IPv6 only when the expected prefix is IPv6", arguments: [
        (nil, IPAddressLiteral.Family.ipv4), ("198.51.100.0/24", .ipv4), ("2001:db8::/32", .ipv6),
    ] as [(String?, IPAddressLiteral.Family)])
    func askedFamily(prefix: String?, family: IPAddressLiteral.Family) throws {
        let expect = try prefix.map { CheckDefinition.LookupExpectation.addressWithin(try CheckDefinition.prefix($0)) }
        let kind = CheckDefinition.Kind.resolverQuery(resolver: try address("192.0.2.53"), name: try CheckDefinition.name("example.org"), expect: expect)
        #expect(try CheckDefinition(kind: kind).askedFamily == family)
    }
}
