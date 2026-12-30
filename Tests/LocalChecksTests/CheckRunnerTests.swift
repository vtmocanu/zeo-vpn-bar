import Foundation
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

    /// The outcomes of one Run all, in the order of `checks`.
    static func all(_ runner: CheckRunner, _ checks: [CheckDefinition]) async -> [CheckRunOutcome] {
        var outcomes: [CheckID: CheckRunOutcome] = [:]
        for await (check, outcome) in await runner.runAll(checks) { outcomes[check.id] = outcome }
        return checks.compactMap { outcomes[$0.id] }
    }

    static func start(_ runner: CheckRunner, _ check: CheckDefinition) -> Task<CheckRunOutcome, Never> {
        Task { await runner.run(check) }
    }

    @Test("run all runs the whole list in order, four at a time, and a second one joins it")
    func runAll() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let checks = try (1...16).map { try connectCheck(Self.host($0)) }
        await runner.use(checks)
        let requests = [Task { await Self.all(runner, checks) }, Task { await Self.all(runner, checks) }]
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

    @Test("run all with an older list starts nothing that is not saved, and answers for it")
    func runAllOlderList() async throws {
        // Everything is answered at once, so a wrong start fails and does not hang.
        let transport = FakeTransport(answers: [Self.host(1): .connected, Self.host(2): .connected, Self.host(3): .connected])
        let runner = CheckRunner(transport: transport, clock: ManualClock(), date: { Date(timeIntervalSince1970: 1000) })
        let (kept, old) = (try connectCheck(Self.host(1)), try connectCheck(Self.host(2)))
        let edited = try connectCheck(Self.host(3), id: old.id)
        await runner.use([kept, edited])
        let outcomes = await Self.all(runner, [old, kept])
        // One attempt, and its result is the kept one's.
        #expect(transport.attemptCount == 1)
        try #require(outcomes.count == 2)
        #expect(outcomes[0] == .cancelled)
        let first = try Self.finished(outcomes[1])
        #expect(first.id == kept.id && first.number == 1 && first.ended == Date(timeIntervalSince1970: 1000))
        // Runs are numbered as they end.
        #expect(try Self.finished(await runner.run(kept)).number == 2)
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
        #expect(await Self.all(runner, [check]) == [.cancelled])
        let tooMany = try (1...CheckRunner.maximumChecks + 1).map { try connectCheck(Self.host($0)) }
        await runner.use(tooMany)
        #expect(await Self.all(runner, tooMany).allSatisfy { $0 == .cancelled })
        #expect(await runner.load == (0, 0))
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

    @Test("a draft goes before what waits, one at a time, and touches no saved check")
    func draft() async throws {
        let transport = FakeTransport()
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let checks = try (1...6).map { try connectCheck(Self.host($0)) }
        await runner.use(checks)
        let all = Task { await Self.all(runner, checks) }
        await Self.reach(4, 2, runner)
        var started = transport.started.makeAsyncIterator()
        for _ in 1...4 { _ = await started.next() }

        // The form gives the ID of the check it edits; the run gets its own.
        let edited = try connectCheck(Self.host(50), id: checks[4].id)
        let first = Task { await runner.tryOut(edited, trial: 1) }
        await Self.reach(4, 3, runner)
        let second = Task { await runner.tryOut(edited, trial: 2) }
        #expect(await first.value == .cancelled)
        await Self.reach(4, 3, runner)
        transport.answer(try #require(transport.running.first).rawValue, .connected)
        #expect(await started.next()?.rawValue == Self.host(50))
        transport.answer(Self.host(50), .refused)
        let result = try Self.finished(await second.value)
        #expect(result.observation == .refused(candidates: 1))
        #expect(!checks.map(\.id).contains(result.id))

        // Taking the saved list again leaves a draft alone; ending it does not.
        let third = Task { await runner.tryOut(edited, trial: 3) }
        while !transport.running.map(\.rawValue).contains(Self.host(50)) {
            if let other = transport.running.first(where: { $0.rawValue != Self.host(50) }) { transport.answer(other.rawValue, .connected) }
            await Task.yield()
        }
        await runner.use(checks)
        #expect(transport.running.map(\.rawValue).contains(Self.host(50)))
        await runner.endTrial(3)
        #expect(await third.value == .cancelled)
        while await runner.load != (0, 0) {
            for address in transport.running { transport.answer(address.rawValue, .connected) }
            await Task.yield()
        }
        #expect(try await all.value.map(Self.finished).count == 6)
    }

    @Test("a late end or start of an older trial touches nothing, and two drafts never run at once")
    func trialNumbers() async throws {
        let transport = FakeTransport(isSlowToStop: true)
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let draft = try connectCheck()
        let one = Task { await runner.tryOut(draft, trial: 1) }
        await Self.reach(1, 0, runner)
        while transport.running.isEmpty { await Task.yield() }
        let two = Task { await runner.tryOut(draft, trial: 2) }
        #expect(await one.value == .cancelled)
        // The first one's connection has not stopped, so the second waits.
        await Self.reach(1, 1, runner)
        await runner.endTrial(1)
        #expect(await runner.tryOut(draft, trial: 1) == .cancelled)
        #expect(await runner.load == (1, 1))
        transport.answer(Self.host(1), .interrupted)
        await Self.reach(1, 0, runner)
        while transport.running.isEmpty { await Task.yield() }
        transport.answer(Self.host(1), .connected)
        #expect(try Self.finished(await two.value).verdict == .pass)
        // Its form closed before the start arrived.
        await runner.endTrial(3)
        #expect(await runner.tryOut(draft, trial: 3) == .cancelled)
        #expect(await runner.load == (0, 0))
    }

    @Test("a place is free only once the transport has stopped")
    func slowToStop() async throws {
        let transport = FakeTransport(isSlowToStop: true)
        let runner = CheckRunner(transport: transport, clock: ManualClock())
        let checks = try (1...5).map { try connectCheck(Self.host($0)) }
        await runner.use(checks)
        let all = Task { await Self.all(runner, checks) }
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
