import Foundation
@testable import ProfileStore
import Testing
import VPNCore
@testable import LocalChecks
@testable import ZeoVPNBarUI

/// Answers every connection at once, or when told to.
private final class InstantTransport: CheckTransport, @unchecked Sendable {
    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome { .failed }

    private let lock = NSLock()
    private var addresses: [String] = []
    let outcome: ConnectOutcome

    init(_ outcome: ConnectOutcome = .connected) { self.outcome = outcome }

    var tried: [String] { lock.withLock { addresses } }

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        lock.withLock { addresses.append(address.rawValue) }
        return outcome
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
    func lookUp(_ name: String) -> any HostLookup { SystemHostLookup(name) }
}

/// The model's time: a wait ends when the test moves the clock past it.
@MainActor
final class Timeline {
    private(set) var now = ContinuousClock.now
    private var waits: [(until: ContinuousClock.Instant, continuation: AsyncStream<Void>.Continuation)] = []
    /// Waits asked for so far.
    private(set) var count = 0
    var next: ContinuousClock.Instant? { waits.last?.until }

    func wait(until instant: ContinuousClock.Instant) async throws {
        let (stream, continuation) = AsyncStream.makeStream(of: Void.self)
        count += 1
        guard instant > now else { return }
        waits.append((instant, continuation))
        for await _ in stream { return }
        throw CancellationError()
    }

    func advance(minutes: Int) {
        now = now.advanced(by: .seconds(minutes * 60))
        for wait in waits where wait.until <= now { wait.continuation.yield() }
        waits.removeAll { $0.until <= now }
    }
}

/// PRD #48: the page's list, its results and the schedule.
@Suite("Checks model", .timeLimit(.minutes(1)))
@MainActor
struct ChecksModelTests {
    let paths = ProfileStorePaths(baseDirectory: UIFixtures.makeBase())
    private let time = Timeline()

    private func model(_ transport: InstantTransport) -> ChecksModel {
        let model = ChecksModel(store: CheckStore(paths: paths), runner: CheckRunner(
            transport: transport, clock: ContinuousClock(), date: { Date(timeIntervalSince1970: 1000) }
        ))
        let time = time
        model.now = { time.now }
        model.sleep = { try await time.wait(until: $0) }
        return model
    }

    static func check(_ number: Int, id: CheckID = CheckID(), every schedule: CheckDefinition.Schedule? = nil) throws -> CheckDefinition {
        var form = CheckForm()
        form.host = "192.0.2.\(number)"
        form.schedule = schedule
        return try form.definition(id: id)
    }

    @Test("what is saved is shown, runs, and is there after a restart")
    func saveAndRun() async throws {
        let transport = InstantTransport()
        let model = model(transport)
        #expect(!model.canAdd(to: .thisMac))
        await model.start()
        #expect(model.canAdd(to: .thisMac) && model.checks.isEmpty)
        let check = try Self.check(1)
        #expect(await model.save(check) == nil)
        await model.run(check)
        #expect(model.lastRuns[check.id]?.result.verdict == .pass && model.failedChecks.isEmpty)
        #expect(model.lastRuns[check.id]?.result.ended == Date(timeIntervalSince1970: 1000))
        #expect(model.running.isEmpty)
        let second = self.model(transport)
        await second.start()
        #expect(second.checks == [check] && second.lastRuns.isEmpty)
    }

    @Test("an edit drops the old result, and a delayed run of the old version leaves none")
    func edit() async throws {
        let model = model(InstantTransport())
        await model.start()
        let old = try Self.check(1)
        await model.save(old)
        await model.run(old)
        let new = try Self.check(2, id: old.id)
        await model.save(new, replacing: old)
        #expect(model.checks == [new] && model.lastRuns.isEmpty)
        await model.run(old)
        #expect(model.lastRuns.isEmpty && model.running.isEmpty)
    }

    @Test("run all gives every check a result; a deleted one loses it")
    func runAllAndDelete() async throws {
        let model = model(InstantTransport(.refused))
        await model.start()
        let checks = try (1...6).map { try Self.check($0) }
        for check in checks { await model.save(check) }
        await model.runAll()
        #expect(model.lastRuns.count == 6)
        #expect(model.lastRuns.values.allSatisfy { $0.result.verdict == .failed })
        // One failed run by hand counts here, and never as failing.
        #expect(model.failedChecks == Set(checks.map(\.id)) && model.failing.isEmpty)
        await model.delete(checks[0])
        #expect(model.checks == Array(checks.dropFirst()) && model.lastRuns.count == 5)
        #expect(model.failedChecks == Set(checks.dropFirst().map(\.id)))
    }

    @Test("a form or a question about an older version changes nothing")
    func staleChanges() async throws {
        let model = model(InstantTransport())
        await model.start()
        let seen = try Self.check(1)
        await model.save(seen)
        // Another copy of the app changes it, then deletes it.
        let other = CheckStore(paths: paths)
        let changed = try Self.check(2, id: seen.id)
        try await other.save([changed])
        #expect(await model.save(try Self.check(3, id: seen.id), replacing: seen) == .changedMeanwhile)
        #expect(model.checks == [changed] && model.problem == .changedMeanwhile)
        #expect(await model.delete(seen) == .changedMeanwhile)
        #expect(model.checks == [changed])
        try await other.save([])
        #expect(await model.save(try Self.check(3, id: seen.id), replacing: changed) == .changedMeanwhile)
        #expect(model.checks.isEmpty)
    }

    @Test("changes made at the same time each report their own outcome")
    func ownOutcome() async throws {
        let model = model(InstantTransport())
        await model.start()
        let (first, second, never) = (try Self.check(1), try Self.check(2), try Self.check(3))
        async let saved = model.save(first)
        async let refused = model.save(try Self.check(4, id: never.id), replacing: never)
        async let alsoSaved = model.save(second)
        let outcomes = try await [saved, refused, alsoSaved]
        #expect(outcomes == [nil, .changedMeanwhile, nil])
        #expect(Set(model.checks) == [first, second])
    }

    @Test("a result is not shown for other content under the same ID and revision")
    func sameRevision() async throws {
        let model = model(InstantTransport())
        await model.start()
        let check = try Self.check(1)
        await model.save(check)
        await model.run(check)
        #expect(model.lastRuns.count == 1)
        let other = try CheckDefinition(id: check.id, revision: check.revision, kind: try Self.check(2).kind)
        try await CheckStore(paths: paths).save([other])
        await model.start()
        #expect(model.checks == [other] && model.lastRuns.isEmpty)
    }

    @Test("a result that arrives late does not replace a newer one")
    func lateResult() async throws {
        let model = model(InstantTransport())
        await model.start()
        let check = try Self.check(1)
        await model.save(check)
        func result(_ number: UInt64, _ observation: CheckObservation) -> CheckResult {
            var result = CheckResult(id: check.id, revision: check.revision, observation: observation,
                                     verdict: check.verdict(for: observation), elapsed: .zero)
            result.number = number
            return result
        }
        model.show(result(2, .notConnected), of: check)
        model.show(result(1, .timedOut), of: check)
        #expect(model.lastRuns[check.id]?.result.number == 2)
        model.show(result(3, .timedOut), of: check)
        #expect(model.lastRuns[check.id]?.result.number == 3)
    }

    @Test("two checks with one revision both keep their schedule")
    func sharedRevision() async throws {
        let transport = InstantTransport()
        let model = model(transport)
        let first = try Self.check(1, every: .five)
        let second = try CheckDefinition(revision: first.revision, kind: try Self.check(2).kind, schedule: .five)
        try await CheckStore(paths: paths).save([first, second])
        await model.start()
        while time.count < 1 { await Task.yield() }
        time.advance(minutes: 5)
        while transport.tried.count < 2 { await Task.yield() }
        #expect(Set(transport.tried) == ["192.0.2.1", "192.0.2.2"])
    }

    @Test("trying a draft saves and shows nothing")
    func draft() async throws {
        let model = model(InstantTransport())
        await model.start()
        guard case .finished(let result) = await model.tryOut(try Self.check(1), trial: model.newTrial()) else { Issue.record("no result"); return }
        #expect(result.verdict == .pass)
        #expect(model.checks.isEmpty && model.lastRuns.isEmpty)
    }

    @Test("a file that cannot be read is kept until the user starts over; a newer one always")
    func unreadable() async throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        let file = paths.storeDirectory.appendingPathComponent("checks.json")
        try Data("broken".utf8).write(to: file)
        let model = model(InstantTransport())
        await model.start()
        #expect(model.state == .unreadable && !model.canAdd(to: .thisMac))
        #expect(await model.save(try Self.check(1)) == .notSaved)
        #expect(model.problem == .notSaved)
        #expect(try Data(contentsOf: file) == Data("broken".utf8))
        await model.startOver()
        #expect(model.state == .ready([]) && model.problem == nil)

        let newer = Data(#"{"schemaVersion":6}"#.utf8)
        try newer.write(to: file)
        await model.start()
        #expect(model.state == .newerVersion)
        await model.startOver()
        #expect(model.problem == .notReset)
        #expect(try Data(contentsOf: file) == newer)
    }

    @Test("a scheduled check runs once per interval, first after one interval, and once after a long sleep")
    func schedule() async throws {
        let transport = InstantTransport()
        let model = model(transport)
        await model.start()
        let check = try Self.check(1, every: .fifteen)
        await model.save(check)
        await model.save(try Self.check(2))
        while time.count < 2 { await Task.yield() }
        time.advance(minutes: 14)
        #expect(transport.tried.isEmpty)
        time.advance(minutes: 1)
        while model.lastRuns[check.id] == nil || time.count < 3 { await Task.yield() }
        #expect(transport.tried == ["192.0.2.1"])
        // Six intervals pass at once.
        time.advance(minutes: 90)
        while transport.tried.count < 2 || time.count < 4 { await Task.yield() }
        #expect(time.next == time.now.advanced(by: .seconds(15 * 60)))
        #expect(transport.tried == ["192.0.2.1", "192.0.2.1"])
    }

    @Test("saving another check does not put off one that is waiting")
    func scheduleSurvivesSaves() async throws {
        let model = model(InstantTransport())
        await model.start()
        await model.save(try Self.check(1, every: .five))
        while time.count < 1 { await Task.yield() }
        let due = time.next
        time.advance(minutes: 3)
        await model.save(try Self.check(2, every: .sixty))
        while time.count < 2 { await Task.yield() }
        #expect(time.next == due)
    }

    // MARK: The form

    @Test("the option to notify is kept in the form and saved only where it fits")
    func formNotifies() throws {
        var form = CheckForm()
        (form.host, form.notifiesWhenFailing) = ("example.org", true)
        #expect(try !form.canNotify && !form.definition().notifiesWhenFailing)
        form.schedule = .five
        #expect(try form.canNotify && form.definition().notifiesWhenFailing)
        #expect(try CheckForm(form.definition()) == form)
        form.connectExpectation = nil
        #expect(try !form.canNotify && !form.definition().notifiesWhenFailing)
        (form.subject, form.name) = (.systemLookup, "example.org")
        #expect(form.canNotify)
        form.lookupChoice = .none
        #expect(!form.canNotify)
    }

    @Test("a check comes back from the form as it was, with a new revision")
    func formRoundTrip() throws {
        let name = try CheckDefinition.name("example.org")
        let resolver = try CheckDefinition.resolver("198.51.100.53")
        let kinds: [CheckDefinition.Kind] = [
            .tcpConnect(try CheckDefinition.endpoint(host: "example.org", port: "8443"), expect: .isRefused),
            .tcpConnect(try CheckDefinition.endpoint(host: "example.org", port: "443"), expect: nil),
            .resolverQuery(resolver: resolver, name: name, expect: .addressWithin(try CheckDefinition.prefix("198.51.100.0/24"))),
            .systemLookup(name: name, expect: .anyAddress), .systemLookup(name: name, expect: nil),
        ]
        for kind in kinds {
            let check = try CheckDefinition(kind: kind, timeout: .ten, schedule: .sixty)
            let copy = try CheckForm(check).definition(id: check.id)
            #expect(copy.kind == kind && copy.timeout == .ten && copy.schedule == .sixty && copy.id == check.id)
            #expect(copy.revision != check.revision)
        }
    }

    @Test("a mistake is shown at its field; spaces around a value are none")
    func formProblems() throws {
        func field(_ change: (inout CheckForm) -> Void) -> CheckForm.Field? {
            var form = CheckForm()
            (form.host, form.resolver, form.name, form.prefix) = ("example.org", "198.51.100.53", "example.org", "198.51.100.0/24")
            change(&form)
            do throws(CheckForm.Problem) { _ = try form.definition() } catch { return error.field }
            return nil
        }
        #expect(field { $0.host = " example.org " } == nil)
        #expect(field { $0.host = "" } == .host)
        #expect(field { $0.host = "224.0.0.1" } == .host)
        #expect(field { $0.port = "0" } == .port)
        #expect(field { $0.subject = .resolver; $0.resolver = "dns.example" } == .resolver)
        #expect(field { $0.subject = .resolver; $0.resolver = "0.0.0.0" } == .resolver)
        #expect(field { $0.subject = .resolver; $0.name = "192.0.2.1" } == .name)
        #expect(field { $0.subject = .systemLookup; $0.name = "" } == .name)
        #expect(field { $0.subject = .systemLookup; $0.lookupChoice = .within; $0.prefix = "198.51.100.1/24" } == .prefix)
        // Fields of another subject do not matter.
        #expect(field { $0.host = ""; $0.subject = .systemLookup } == nil)
    }
}
