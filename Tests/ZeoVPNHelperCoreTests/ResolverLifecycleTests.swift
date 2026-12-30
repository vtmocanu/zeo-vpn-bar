import Darwin
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// The offline M3 resolver lifecycle against the fake store and guard table:
/// guards before publication, measurement 17's readiness rule, the bounded
/// withdrawal, teardown and recovery. Values are synthetic documentation
/// addresses.
struct ResolverLifecycleTests {
    private typealias Lifecycle = ResolverLifecycle
    private typealias Checkpoint = DNSConfiguredCheckpoint
    private struct CommitFailure: Error {}

    /// The committed record, as a journal would hold it; `failAt` fails the
    /// commit with that index (0-based) once.
    private final class Journal {
        var record: ResolverLifecycleRecord?
        var history: [ResolverLifecycleRecord?] = []
        var failAt: Int?
        /// Runs after each successful commit, with the committed record.
        var onCommit: (ResolverLifecycleRecord?) -> Void = { _ in }
        func commit(_ next: ResolverLifecycleRecord?) throws {
            if failAt == history.count { failAt = nil; history.append(record); throw CommitFailure() }
            record = next
            history.append(next)
            onCommit(next)
        }
    }

    private final class Clock {
        let base = ContinuousClock.now
        lazy var now = base
        func at(_ milliseconds: Int) -> ContinuousClock.Instant { base + .milliseconds(milliseconds) }
    }

    /// Counts store calls and injects read failures over one double session;
    /// the lifecycle and its publication use this wrapper as their session.
    private final class CountingSession: ResolverStoreSession, @unchecked Sendable {
        let inner: ResolverStoreDouble.Session
        var adds = 0, removes = 0
        /// The next N reads fail as unavailable.
        var failReads = 0
        /// The next remove reports success without removing.
        var ignoreRemove = false
        /// Runs on every read, before it.
        var onRead: () -> Void = {}

        init(_ inner: ResolverStoreDouble.Session) { self.inner = inner }

        func addTemporary(_ key: ResolverKey, _ entry: ResolverEntry) throws(ResolverStoreError) {
            adds += 1
            try inner.addTemporary(key, entry)
        }

        func read(_ key: ResolverKey) throws(ResolverStoreError) -> ResolverStoreValue {
            onRead()
            if failReads > 0 { failReads -= 1; throw .unavailable }
            return try inner.read(key)
        }

        func remove(_ key: ResolverKey) throws(ResolverStoreError) {
            removes += 1
            if ignoreRemove { ignoreRemove = false; return }
            try inner.remove(key)
        }

        func helperKeys() throws(ResolverStoreError) -> [ResolverKey] { try inner.helperKeys() }
        func close() { inner.close() }
    }

    private let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000021")!
    private let otherAttempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000022")!
    private let fixedKey = ResolverKey(token: String(repeating: "c3", count: 16))!
    private let servers = ["198.51.100.53", "198.51.100.55"].map { IPAddressLiteral(rawValue: $0)! }
    private let domains = ["a.test"].map { DNSDomain(rawValue: $0)! }
    private let guardA = GuardRoute(prefix: IPPrefix(rawValue: "198.51.100.52/31")!, loopbackIndex: 1)!
    private let guardB = GuardRoute(prefix: IPPrefix(rawValue: "198.51.100.54/31")!, loopbackIndex: 1)!
    private let tunnel: UInt32 = 21

    private var plan: RouteSliceDNSPlan.Plan { plan(servers) }

    private func plan(_ servers: [IPAddressLiteral]) -> RouteSliceDNSPlan.Plan {
        .init(servers: servers, serverRoutes: [], matchDomains: domains, skippedServers: [], skippedDomains: [])
    }

    private func entry() throws -> ResolverEntry { try ResolverEntry(servers: servers, matchDomains: domains, interfaceName: nil) }

    private struct Harness {
        let store: ResolverStoreDouble
        let session: CountingSession
        let table: GuardTableDouble
        let journal: Journal
        let clock: Clock
        let lifecycle: ResolverLifecycle

        init(attempt: AttemptID, tunnel: UInt32, key: ResolverKey) {
            let store = ResolverStoreDouble(), table = GuardTableDouble(), journal = Journal(), clock = Clock()
            let session = CountingSession(store.session())
            self.lifecycle = ResolverLifecycle(attempt: attempt, tunnelIndex: tunnel, session: session, guardTable: table,
                                               commit: journal.commit, now: { clock.now }, makeKey: { key })
            self.store = store; self.session = session; self.table = table; self.journal = journal; self.clock = clock
        }
    }

    private func harness() -> Harness { Harness(attempt: attempt, tunnel: tunnel, key: fixedKey) }

    private func prepared() throws -> Harness {
        let h = harness()
        #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.guardsReady))
        return h
    }

    private func published() throws -> Harness {
        let h = try prepared()
        #expect(h.lifecycle.publish() == .advanced(.published(addedAt: h.clock.base)))
        return h
    }

    /// Checkpoint evidence for the harness's publication; `configured: false`
    /// reads the key back absent.
    private func evidence(configured: Bool = true, attempt: AttemptID? = nil, key: ResolverKey? = nil,
                          expected: ResolverEntry? = nil, guards: [GuardRoute]? = nil, tunnel: UInt32? = nil) throws -> Checkpoint.Evidence {
        let entry = try entry()
        let publication = Checkpoint.Publication(attempt: attempt ?? self.attempt, key: key ?? fixedKey)
        let required = guards ?? [guardA, guardB]
        let index = tunnel ?? self.tunnel
        return .init(publication: publication, expected: expected ?? entry, tunnelInterfaceIndex: index, requiredGuards: required,
                     readback: (publication, configured ? .entry(entry) : .absent),
                     rendering: (publication, domains.map { Checkpoint.RenderedResolver(domain: $0, servers: servers.map(Checkpoint.RenderedResolver.Server.address)) }),
                     serverRoutes: (publication, Dictionary(uniqueKeysWithValues: servers.map { ($0, Checkpoint.ServerRoute.tunnel(interfaceIndex: index)) })),
                     guards: (publication, Dictionary(uniqueKeysWithValues: required.map { ($0, ProtectionRouteObservation.matching) })))
    }

    /// One poll starting `start` ms after the add, lasting `duration` ms.
    @discardableResult
    private func poll(_ h: Harness, _ start: Int, duration: Int = 10, configured: Bool = true) throws -> Lifecycle.Step {
        h.lifecycle.poll(try evidence(configured: configured), start: h.clock.at(start), end: h.clock.at(start + duration))
    }

    private func record(_ guards: [(GuardRoute, GuardRecord.Phase)], resolver: ResolverRecord? = nil) -> ResolverLifecycleRecord {
        .init(guards: guards.map { GuardRecord(route: $0.0, phase: $0.1) }, resolver: resolver)
    }

    // MARK: Happy path

    @Test("guards are installed and verified before the add; two separated passes make DNS configured")
    func happyPath() throws {
        let h = try published()
        let resolver = ResolverRecord(key: fixedKey, digest: try entry().digest, phase: .intent)
        #expect(h.journal.history == [
            record([(guardA, .intent)]), record([(guardA, .applied)]),
            record([(guardA, .applied), (guardB, .intent)]), record([(guardA, .applied), (guardB, .applied)]),
            record([(guardA, .applied), (guardB, .applied)], resolver: resolver),
            record([(guardA, .applied), (guardB, .applied)], resolver: resolver.with(.published)),
        ])
        #expect(h.table.rows == [GuardTableDouble.row(guardA), GuardTableDouble.row(guardB)])
        #expect(h.store.value(fixedKey) == .entry(try entry()) && h.lifecycle.key == fixedKey)
        #expect(try poll(h, 0) == .advanced(.published(addedAt: h.clock.base)))
        #expect(try poll(h, 120) == .advanced(.configured(readyAt: h.clock.at(130))))
        #expect(h.lifecycle.label == .dnsConfigured && h.lifecycle.blocksRepublication)
        #expect(!Lifecycle.newLookupsProtected && !Lifecycle.dnsProtected)
    }

    @Test("the published entry carries no InterfaceName (the slice contract, measurement 9b)")
    func publishedEntryHasNoInterfaceName() throws {
        let h = try published()
        guard case .entry(let entry) = h.store.value(fixedKey) else {
            Issue.record("no entry published")
            return
        }
        #expect(entry.interfaceName == nil)
        #expect(Set(entry.storeValue.keys) == ["ServerAddresses", "SupplementalMatchDomains", "SupplementalMatchOrders"])
    }

    @Test("prepare refuses a non-publishing plan, bad guard lists, an invalid tunnel and a second call, mutating nothing")
    func prepareRefusals() throws {
        let empty = RouteSliceDNSPlan.Plan(servers: [], serverRoutes: [], matchDomains: [], skippedServers: [], skippedDomains: [])
        for (plan, guards) in [(empty, [guardA]), (plan, []), (plan, [guardA, guardA])] {
            let h = harness()
            #expect(h.lifecycle.prepare(plan: plan, guards: guards) == .invalidInput)
            #expect(h.table.installs == 0 && h.journal.history.isEmpty && h.lifecycle.state == .idle)
        }
        let zero = Harness(attempt: attempt, tunnel: 0, key: fixedKey)
        #expect(zero.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .invalidInput)
        let h = try prepared()
        #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .invalidInput)
    }

    @Test("the guards must cover every server, each guard some server, with unique prefixes and IPv4 servers only")
    func guardCoverage() throws {
        let unrelated = GuardRoute(prefix: IPPrefix(rawValue: "203.0.113.52/31")!, loopbackIndex: 1)!
        let sameKey = GuardRoute(prefix: guardA.prefix, loopbackIndex: 2)!
        let v6 = plan([servers[0], IPAddressLiteral(rawValue: "2001:db8::53")!])
        let refused: [(RouteSliceDNSPlan.Plan, [GuardRoute])] = [
            (plan, [unrelated]), (plan, [guardA, guardB, unrelated]), (plan, [guardA]),
            (plan, [guardA, sameKey, guardB]), (v6, [guardA]),
        ]
        for (plan, guards) in refused {
            let h = harness()
            #expect(h.lifecycle.prepare(plan: plan, guards: guards) == .invalidInput)
            #expect(h.table.installs == 0 && h.journal.history.isEmpty && h.lifecycle.state == .idle)
        }
        // One /31 covers both addresses of its pair.
        let pair = plan(["198.51.100.52", "198.51.100.53"].map { IPAddressLiteral(rawValue: $0)! })
        let h = harness()
        #expect(h.lifecycle.prepare(plan: pair, guards: [guardA]) == .advanced(.guardsReady))
        #expect(h.table.rows == [GuardTableDouble.row(guardA)])
    }

    // MARK: Guards

    @Test("a stop before a guard write rolls back what this preparation wrote, records nothing, ends interrupted",
          arguments: [0, 1])
    func interruptedPreparation(allowed: Int) throws {
        let h = harness()
        var asked = 0
        let step = h.lifecycle.prepare(plan: plan, guards: [guardA, guardB],
                                       proceed: { asked += 1; return asked <= allowed })
        #expect(step == .advanced(.dnsFailed(.interrupted)))
        #expect(h.table.rows.isEmpty && h.table.installs == allowed && h.lifecycle.record == nil && h.journal.record == nil)
        #expect(try h.store.session().helperKeys().isEmpty)
    }

    @Test("a stop that lands during the resolver intent commit skips the add: rolled back, nothing recorded")
    func interruptedAdd() throws {
        let h = try prepared()
        var stopped = false
        h.journal.onCommit = { next in if next?.resolver != nil { stopped = true } }
        #expect(h.lifecycle.publish(proceed: { !stopped }) == .advanced(.dnsFailed(.interrupted)))
        #expect(stopped && h.session.adds == 0)
        #expect(h.table.rows.isEmpty && h.lifecycle.record == nil && h.journal.record == nil)
    }

    @Test("a reconnect resets readiness: a pass before it never pairs with one after it")
    func readinessResets() throws {
        let h = try published()
        try poll(h, 0)
        h.lifecycle.resetReadiness()
        // The pair that would have been ready only anchors a new run.
        #expect(try poll(h, 120) == .advanced(.published(addedAt: h.clock.base)))
        #expect(try poll(h, 240) == .advanced(.configured(readyAt: h.clock.at(250))))
    }

    @Test("a stop that lands during the final guard dump before the add: zero adds")
    func interruptedDuringFinalDump() throws {
        let h = try prepared()
        final class Flag: @unchecked Sendable { var value = false }
        let stopped = Flag()
        h.table.onDump = { stopped.value = true }
        #expect(h.lifecycle.publish(proceed: { !stopped.value }) == .advanced(.dnsFailed(.interrupted)))
        #expect(stopped.value && h.session.adds == 0)
        #expect(h.table.rows.isEmpty && h.lifecycle.record == nil && h.journal.record == nil)
    }

    @Test("a stop that lands during a guard intent commit skips that write")
    func interruptedDuringCommit() throws {
        let h = harness()
        var stopped = false
        // The second guard's intent commit is where the stop lands.
        h.journal.onCommit = { next in if (next?.guards.count ?? 0) == 2 { stopped = true } }
        let step = h.lifecycle.prepare(plan: plan, guards: [guardA, guardB], proceed: { !stopped })
        #expect(step == .advanced(.dnsFailed(.interrupted)))
        #expect(h.table.installs == 1 && h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("an exact or different pre-existing row at a guard key fails closed: nothing installed or published, the row untouched")
    func foreignGuard() throws {
        for row in [GuardTableDouble.row(guardB), GuardTableDouble.row(guardB, flags: UInt32(RTF_UP | RTF_STATIC))] {
            let h = harness()
            h.table.add(row)
            #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.dnsFailed(.foreignGuard)))
            #expect(h.table.installs == 0 && h.table.rows == [row] && h.journal.history.isEmpty)
            #expect(h.lifecycle.publish() == .invalidInput && h.session.adds == 0 && h.lifecycle.label == .dnsFailed)
        }
    }

    @Test("a row raced in before a guard's install rolls back only our own guard and leaves the foreign row")
    func raceOnInstall() throws {
        let h = harness()
        let foreign = GuardTableDouble.row(guardB)
        h.table.raceBeforeInstall[guardB] = foreign
        #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.dnsFailed(.foreignGuard)))
        #expect(h.table.rows == [foreign] && h.table.removes == 1 && h.journal.record == nil)
    }

    @Test("a readback that is not exact holds that guard's intent; earlier guards are removed")
    func inexactReadback() throws {
        let h = harness()
        h.table.installFlags[guardB] = GuardTableDouble.guardFlags | UInt32(RTF_BLACKHOLE)
        #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB])
            == .advanced(.dnsFailedCleanupPending(.guardAmbiguous(guardB))))
        #expect(h.table.rows.count == 1 && h.table.rows[0].prefix == guardB.prefix && h.table.removes == 1)
        #expect(h.journal.record == record([(guardB, .intent)]) && h.lifecycle.label == .dnsFailedCleanupPending)
    }

    @Test("a failed install is pruned on proven absence; an unreadable dump holds it")
    func failedInstall() throws {
        let h = harness()
        h.table.failInstall[guardB] = .unavailable
        #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.dnsFailed(.guardNotInstalled)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)

        // The readback after the failed install is unreadable (dumps 1 and 2 are
        // the pre-check and guard A's readback); the rollback's dumps work and
        // prove guard B's key empty, so nothing stays recorded.
        let unread = harness()
        unread.table.failInstall[guardB] = .unavailable
        unread.table.failDumpNumbers = [3]
        #expect(unread.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.dnsFailed(.guardNotInstalled)))
        #expect(unread.table.rows.isEmpty && unread.journal.record == nil)

        // The failed install left a row at the key: the intent is held, never deleted.
        let staged = harness()
        staged.table.failInstall[guardB] = .unavailable
        staged.table.raceBeforeInstall[guardB] = GuardTableDouble.row(guardB)
        #expect(staged.lifecycle.prepare(plan: plan, guards: [guardA, guardB])
            == .advanced(.dnsFailedCleanupPending(.guardAmbiguous(guardB))))
        #expect(staged.table.rows == [GuardTableDouble.row(guardB)] && staged.journal.record == record([(guardB, .intent)]))
    }

    @Test("an unreadable dump before any install fails closed with nothing written")
    func unobservableBeforeInstall() throws {
        let h = harness()
        h.table.failDumps = 1
        #expect(h.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.dnsFailed(.guardUnobservable)))
        #expect(h.table.installs == 0 && h.journal.history.isEmpty)
    }

    // MARK: Publication

    @Test("a collision is reported without a retry; the guards go and the foreign key stays")
    func collision() throws {
        let h = try prepared()
        let foreign = try ResolverEntry(servers: [servers[0]], matchDomains: domains, interfaceName: nil)
        h.store.foreignUpdate(fixedKey, to: .entry(foreign))
        #expect(h.lifecycle.publish() == .advanced(.dnsFailed(.publishFailed)))
        #expect(h.session.adds == 1 && h.store.value(fixedKey) == .entry(foreign))
        #expect(h.table.rows.isEmpty && h.journal.record == nil && !h.lifecycle.blocksRepublication)
    }

    @Test("an add that failed and left nothing is pruned; one that may have stuck keeps the guards and the record")
    func failedAdd() throws {
        let absent = try prepared()
        absent.session.inner.failNext = .unavailable
        #expect(absent.lifecycle.publish() == .advanced(.dnsFailed(.publishFailed)))
        #expect(absent.table.rows.isEmpty && absent.journal.record == nil)

        let present = try prepared()
        present.session.inner.failAfterAdd = .unavailable
        #expect(present.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.resolver(.presentEqual))))
        #expect(present.table.rows.count == 2 && present.journal.record?.resolver?.phase == .intent)
        #expect(present.lifecycle.blocksRepublication)
    }

    @Test("a guard missing or changed between prepare and publish stops the add; our exact guards go")
    func guardChangedBeforeAdd() throws {
        let missing = try prepared()
        missing.table.take(guardB.prefix)
        #expect(missing.lifecycle.publish() == .advanced(.dnsFailed(.guardChanged)))
        #expect(missing.session.adds == 0 && missing.table.rows.isEmpty && missing.journal.record == nil)

        let changed = try prepared()
        let foreign = GuardTableDouble.row(guardB, flags: UInt32(RTF_UP | RTF_STATIC))
        changed.table.take(guardB.prefix)
        changed.table.add(foreign)
        #expect(changed.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.guardForeign(guardB))))
        #expect(changed.session.adds == 0 && changed.table.rows == [foreign] && changed.table.removes == 1)
        #expect(changed.journal.record == record([(guardB, .applied)]))

        let unreadable = try prepared()
        unreadable.table.failDumps = 1
        #expect(unreadable.lifecycle.publish() == .advanced(.dnsFailed(.guardChanged)))
        #expect(unreadable.session.adds == 0 && unreadable.table.rows.isEmpty)
    }

    @Test("a guard replaced during the resolver's intent commit stops the add; the foreign row stays")
    func guardReplacedDuringIntentCommit() throws {
        let h = try prepared()
        let foreign = GuardTableDouble.row(guardB, flags: UInt32(RTF_UP | RTF_STATIC))
        h.journal.onCommit = { committed in
            guard committed?.resolver?.phase == .intent, h.table.rows.contains(GuardTableDouble.row(self.guardB)) else { return }
            h.table.take(self.guardB.prefix)
            h.table.add(foreign)
        }
        #expect(h.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.guardForeign(guardB))))
        #expect(h.session.adds == 0 && h.store.keys.isEmpty && h.table.rows == [foreign])
        #expect(h.journal.record == record([(guardB, .applied)]))
    }

    @Test("a refused add whose unused intent cannot be cleared keeps that record and still releases exact guards")
    func refusedAddClearFails() throws {
        let h = try prepared()
        h.table.take(guardB.prefix)
        // The resolver intent is commit 4; clearing it is commit 5.
        h.journal.failAt = h.journal.history.count + 1
        #expect(h.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.resolver(.commitFailed))))
        #expect(h.session.adds == 0 && h.table.rows.isEmpty)
        #expect(h.journal.record?.guards.isEmpty == true && h.journal.record?.resolver?.phase == .intent)
        #expect(h.lifecycle.blocksRepublication)
    }

    @Test("the deadline starts at the add's return, not at publish's")
    func deadlineStamp() throws {
        let h = try prepared()
        h.session.onRead = { h.clock.now = h.clock.at(300) }
        #expect(h.lifecycle.publish() == .advanced(.published(addedAt: h.clock.base)))
    }

    // MARK: Readiness

    @Test("one pass is not readiness, nor a confirmation under 100 ms after the anchor ended")
    func separation() throws {
        let h = try published()
        try poll(h, 0)
        #expect(try poll(h, 60) == .advanced(.published(addedAt: h.clock.base)))
        #expect(try poll(h, 120) == .advanced(.configured(readyAt: h.clock.at(130))))
    }

    @Test("a gap over 250 ms or a failed pass breaks the run, and a later pass anchors anew")
    func brokenRuns() throws {
        let gap = try published()
        try poll(gap, 0)
        #expect(try poll(gap, 300) == .advanced(.published(addedAt: gap.clock.base)))
        #expect(try poll(gap, 420) == .advanced(.configured(readyAt: gap.clock.at(430))))

        let failed = try published()
        try poll(failed, 0)
        try poll(failed, 60, configured: false)
        #expect(try poll(failed, 120) == .advanced(.published(addedAt: failed.clock.base)))
        #expect(try poll(failed, 240) == .advanced(.configured(readyAt: failed.clock.at(250))))
    }

    @Test("a confirmation ending after the deadline never counts")
    func lateConfirmation() throws {
        let h = try published()
        try poll(h, 9_900)
        // Separated and unbroken, but it ends at 10.03 s.
        #expect(try poll(h, 10_020) == .advanced(.published(addedAt: h.clock.base)))
    }

    @Test("polls under 50 ms apart, before the add or ending before they start are refused")
    func pollSpacing() throws {
        let h = try published()
        try poll(h, 0)
        #expect(try poll(h, 30) == .invalidInput)
        let early = h.clock.base - .milliseconds(1)
        #expect(h.lifecycle.poll(try evidence(), start: early, end: h.clock.at(5)) == .invalidInput)
        #expect(h.lifecycle.poll(try evidence(), start: h.clock.at(200), end: h.clock.at(190)) == .invalidInput)
    }

    @Test("evidence for another attempt, key, entry, guard set or tunnel is refused and leaves the run alone")
    func evidenceBinding() throws {
        let h = try published()
        try poll(h, 0)
        let other = try ResolverEntry(servers: [servers[0]], matchDomains: domains, interfaceName: nil)
        let wrong = [
            try evidence(attempt: otherAttempt), try evidence(key: ResolverKey(token: String(repeating: "d4", count: 16))!),
            try evidence(expected: other), try evidence(guards: [guardA]), try evidence(tunnel: tunnel + 1),
        ]
        for bad in wrong { #expect(h.lifecycle.poll(bad, start: h.clock.at(120), end: h.clock.at(130)) == .invalidInput) }
        #expect(try poll(h, 180) == .advanced(.configured(readyAt: h.clock.at(190))))
        #expect(harness().lifecycle.poll(try evidence(), start: h.clock.at(0), end: h.clock.at(10)) == .invalidInput)
    }

    // MARK: Withdrawal

    @Test("at the deadline the entry is withdrawn, then the guards; a later pass cancels nothing")
    func withdrawal() throws {
        let h = try published()
        try poll(h, 0)
        #expect(h.lifecycle.deadlineReached(now: h.clock.at(9_999)) == .invalidInput)
        #expect(h.lifecycle.deadlineReached(now: h.clock.at(10_000)) == .advanced(.dnsFailed(.notReady)))
        #expect(h.store.value(fixedKey) == .absent && h.session.removes == 1)
        #expect(h.table.rows.isEmpty && h.journal.record == nil && h.lifecycle.label == .dnsFailed)
        #expect(try poll(h, 10_100) == .invalidInput)
        // The resolver's removal was committed before the first guard's.
        let removing = h.journal.history.firstIndex { $0?.resolver?.phase == .removing }
        let guardRemoving = h.journal.history.firstIndex { $0?.guards.contains { $0.phase == .removing } == true }
        #expect(removing != nil && guardRemoving != nil && removing! < guardRemoving!)
    }

    @Test("readiness makes the deadline inapplicable")
    func noDeadlineAfterReadiness() throws {
        let h = try published()
        try poll(h, 0)
        try poll(h, 120)
        #expect(h.lifecycle.deadlineReached(now: h.clock.at(10_000)) == .invalidInput)
    }

    @Test("an entry changed, unreadable or unconfirmed through three checks stays with its guards and record, at most one delete")
    func unconfirmedWithdrawal() throws {
        let changed = try ResolverEntry(servers: [servers[1]], matchDomains: domains, interfaceName: nil)
        let cases: [(String, (Harness) -> Void, ResolverOwnership.Hold, Int)] = [
            ("changed", { $0.store.foreignUpdate(fixedKey, to: .entry(changed)) }, .changed, 0),
            ("unreadable", { $0.store.foreignUpdate(fixedKey, to: .unreadable) }, .unreadable, 0),
            ("delete ignored", { $0.session.ignoreRemove = true }, .presentEqual, 1),
        ]
        for (name, fault, hold, deletes) in cases {
            let h = try published()
            fault(h)
            #expect(h.lifecycle.deadlineReached(now: h.clock.at(10_000)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 1)), "\(name)")
            #expect(h.lifecycle.cleanupCheck(now: h.clock.at(12_499)) == .notDue)
            #expect(h.lifecycle.cleanupCheck(now: h.clock.at(12_500)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 2)))
            #expect(h.lifecycle.cleanupCheck(now: h.clock.at(14_999)) == .notDue)
            #expect(h.lifecycle.cleanupCheck(now: h.clock.at(15_000)) == .advanced(.dnsFailedCleanupPending(.resolver(hold))), "\(name)")
            #expect(h.session.removes == deletes && h.table.rows.count == 2 && h.lifecycle.blocksRepublication, "\(name)")
            #expect(h.journal.record?.resolver?.phase == .removing && h.lifecycle.label == .dnsFailedCleanupPending)
            #expect(h.lifecycle.cleanupCheck(now: h.clock.at(20_000)) == .invalidInput)
        }
    }

    @Test("a store that recovers by the second check completes the withdrawal")
    func recoveredWithdrawal() throws {
        let h = try published()
        h.session.failReads = 1
        #expect(h.lifecycle.deadlineReached(now: h.clock.at(10_000)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 1)))
        #expect(h.lifecycle.cleanupCheck(now: h.clock.at(12_500)) == .advanced(.dnsFailed(.notReady)))
        #expect(h.session.removes == 1 && h.table.rows.isEmpty && h.journal.record == nil)
    }

    // MARK: Diagnosis (M3 D3c)

    @Test("the diagnosis records the add, each graded poll's result and the failure; a configured publication has no failure")
    func diagnosisReadiness() throws {
        let h = try published()
        #expect(h.lifecycle.added && h.lifecycle.lastPollReasons == nil && h.lifecycle.firstFailure == nil)
        try poll(h, 0, configured: false)
        #expect(h.lifecycle.lastPollReasons == [.keyMissing] && h.lifecycle.acceptedPolls == 1)
        try poll(h, 100)
        #expect(h.lifecycle.lastPollReasons == [])
        try poll(h, 220)
        #expect(h.lifecycle.label == .dnsConfigured && h.lifecycle.lastPollReasons == [] && h.lifecycle.firstFailure == nil)
        // A refused poll grades nothing and changes nothing.
        #expect(try poll(h, 400, configured: false) == .invalidInput && h.lifecycle.lastPollReasons == [])
    }

    @Test("a missed deadline keeps notReady and the last failed poll's reasons, through a cleanup left pending and teardown")
    func diagnosisNotReady() throws {
        let h = try published()
        try poll(h, 0, configured: false)
        h.session.ignoreRemove = true
        _ = h.lifecycle.deadlineReached(now: h.clock.at(10_000))
        _ = h.lifecycle.cleanupCheck(now: h.clock.at(12_500))
        #expect(h.lifecycle.cleanupCheck(now: h.clock.at(15_000)) == .advanced(.dnsFailedCleanupPending(.resolver(.presentEqual))))
        #expect(h.lifecycle.firstFailure == .notReady && h.lifecycle.lastPollReasons == [.keyMissing] && h.lifecycle.added)
        h.session.ignoreRemove = false
        _ = h.lifecycle.teardown()
        #expect(h.lifecycle.firstFailure == .notReady)
    }

    @Test("a failure before the add has no add and no graded poll; a revocation left pending keeps its reason")
    func diagnosisBeforeAdd() throws {
        let h = harness()
        h.table.add(GuardTableDouble.row(guardB))
        _ = h.lifecycle.prepare(plan: plan, guards: [guardA, guardB])
        #expect(h.lifecycle.firstFailure == .foreignGuard && !h.lifecycle.added && h.lifecycle.lastPollReasons == nil)
        let revoked = try configured()
        revoked.session.ignoreRemove = true
        _ = revoked.lifecycle.revoke(now: revoked.clock.at(3_000))
        _ = revoked.lifecycle.cleanupCheck(now: revoked.clock.at(5_500))
        _ = revoked.lifecycle.cleanupCheck(now: revoked.clock.at(8_000))
        #expect(revoked.lifecycle.label == .dnsFailedCleanupPending && revoked.lifecycle.firstFailure == .activationRevoked)
        #expect(revoked.lifecycle.lastPollReasons == [])
    }

    @Test("an add that returned before its commit failed counts as added; one that failed itself does not")
    func diagnosisAddedAtTheAdd() throws {
        let committed = try prepared()
        committed.journal.failAt = committed.journal.history.count + 1
        #expect(committed.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.resolver(.commitFailed))))
        #expect(committed.lifecycle.added && committed.lifecycle.firstFailure == .publishFailed)
        let failed = try prepared()
        failed.session.inner.failNext = .unavailable
        _ = failed.lifecycle.publish()
        #expect(!failed.lifecycle.added && failed.lifecycle.firstFailure == .publishFailed)
    }

    @Test("the cause is kept from the start of the withdrawal: a later revocation or teardown never replaces it")
    func diagnosisLatchedAtWithdrawal() throws {
        let h = try published()
        h.session.ignoreRemove = true
        #expect(h.lifecycle.deadlineReached(now: h.clock.at(10_000)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 1)))
        #expect(h.lifecycle.firstFailure == .notReady)
        #expect(h.lifecycle.revoke(now: h.clock.at(11_000)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 1)))
        h.session.ignoreRemove = false
        _ = h.lifecycle.teardown()
        #expect(h.lifecycle.firstFailure == .notReady)

        let drifted = try configured()
        drifted.session.ignoreRemove = true
        drifted.store.foreignUpdate(fixedKey, to: .unreadable)
        _ = drifted.lifecycle.readbackLost(now: drifted.clock.at(3_000))
        #expect(drifted.lifecycle.firstFailure == .readbackLost)
        _ = drifted.lifecycle.revoke(now: drifted.clock.at(3_100))
        #expect(drifted.lifecycle.firstFailure == .readbackLost)

        let revoked = try configured()
        revoked.session.ignoreRemove = true
        _ = revoked.lifecycle.revoke(now: revoked.clock.at(3_000))
        #expect(revoked.lifecycle.firstFailure == .activationRevoked)
    }

    // MARK: Teardown

    @Test("teardown removes the entry first, then the guards")
    func teardown() throws {
        let h = try published()
        try poll(h, 0)
        try poll(h, 120)
        #expect(h.lifecycle.teardown() == .advanced(.tornDown))
        #expect(h.store.keys.isEmpty && h.table.rows.isEmpty && h.journal.record == nil && h.lifecycle.label == .none)
        let removing = h.journal.history.firstIndex { $0?.resolver?.phase == .removing }
        let guardRemoving = h.journal.history.firstIndex { $0?.guards.contains { $0.phase == .removing } == true }
        #expect(removing != nil && guardRemoving != nil && removing! < guardRemoving!)
    }

    @Test("an unconfirmed entry keeps every guard; a refused guard delete keeps that guard")
    func teardownPending() throws {
        let changed = try published()
        changed.store.foreignUpdate(fixedKey, to: .unreadable)
        #expect(changed.lifecycle.teardown() == .advanced(.teardownPending(.resolver(.unreadable))))
        #expect(changed.table.rows.count == 2 && changed.lifecycle.label == .cleanupPending)

        let refused = try published()
        refused.table.failRemove[guardB] = .refused
        #expect(refused.lifecycle.teardown() == .advanced(.teardownPending(.guardNotRemoved(guardB))))
        #expect(refused.store.keys.isEmpty && refused.table.rows == [GuardTableDouble.row(guardB)])
        #expect(refused.journal.record == record([(guardB, .removing)]) && refused.lifecycle.label == .cleanupPending)
    }

    @Test("a guard replaced after its removal was committed is held, never deleted")
    func replacedBeforeDelete() throws {
        let h = try prepared()
        let foreign = GuardTableDouble.row(guardB, flags: UInt32(RTF_UP | RTF_STATIC))
        h.journal.onCommit = { committed in
            guard committed?.guards.contains(GuardRecord(route: self.guardB, phase: .removing)) == true,
                  h.table.rows.contains(GuardTableDouble.row(self.guardB)) else { return }
            h.table.take(self.guardB.prefix)
            h.table.add(foreign)
        }
        #expect(h.lifecycle.teardown() == .advanced(.teardownPending(.guardAmbiguous(guardB))))
        #expect(h.table.rows == [foreign] && h.table.removes == 1)
        #expect(h.journal.record == record([(guardB, .removing)]))
    }

    @Test("teardown without a live handle prunes only on proven absence")
    func teardownWithoutHandle() throws {
        let h = try prepared()
        h.session.inner.failAfterAdd = .unavailable
        #expect(h.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.resolver(.presentEqual))))
        #expect(h.lifecycle.teardown() == .advanced(.teardownPending(.resolver(.presentEqual))))
        #expect(h.store.keys == [fixedKey] && h.session.removes == 0)
        h.store.foreignUpdate(fixedKey, to: .absent)
        #expect(h.lifecycle.teardown() == .advanced(.tornDown))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    // MARK: Recovery

    @Test("recovery prunes an absent entry, then deletes applied exact guards and prunes empty ones")
    func recoverAbsent() throws {
        let store = ResolverStoreDouble(), table = GuardTableDouble(), journal = Journal()
        table.add(GuardTableDouble.row(guardA))
        let resolver = ResolverRecord(key: fixedKey, digest: try entry().digest, phase: .published)
        let saved = record([(guardA, .applied), (guardB, .intent)], resolver: resolver)
        #expect(Lifecycle.recover(saved, session: store.session(), guardTable: table, commit: journal.commit) == .cleared)
        #expect(table.rows.isEmpty && table.removes == 1 && journal.record == nil)
    }

    @Test("a present entry holds everything; ambiguous and foreign guards are held, never deleted")
    func recoverHeld() throws {
        let store = ResolverStoreDouble(), table = GuardTableDouble(), journal = Journal()
        let value = try entry()
        store.foreignUpdate(fixedKey, to: .entry(value))
        table.add(GuardTableDouble.row(guardA))
        let resolver = ResolverRecord(key: fixedKey, digest: value.digest, phase: .published)
        let saved = record([(guardA, .applied)], resolver: resolver)
        #expect(Lifecycle.recover(saved, session: store.session(), guardTable: table, commit: journal.commit)
            == .held(saved, .resolver(.presentEqual)))
        #expect(table.removes == 0 && journal.history.isEmpty)

        let ambiguous = record([(guardA, .intent)])
        #expect(Lifecycle.recover(ambiguous, session: store.session(), guardTable: table, commit: journal.commit)
            == .held(ambiguous, .guardAmbiguous(guardA)))
        let foreignTable = GuardTableDouble()
        foreignTable.add(GuardTableDouble.row(guardA, flags: UInt32(RTF_UP | RTF_STATIC)))
        let applied = record([(guardA, .applied)])
        #expect(Lifecycle.recover(applied, session: store.session(), guardTable: foreignTable, commit: journal.commit)
            == .held(applied, .guardForeign(guardA)))
        #expect(table.removes == 0 && foreignTable.removes == 0 && table.rows.count == 1)
    }

    @Test("unrecorded helper keys are reported, never deleted")
    func unrecordedKeys() throws {
        let store = ResolverStoreDouble()
        let stray = ResolverKey(token: String(repeating: "e5", count: 16))!
        store.foreignUpdate(stray, to: .entry(try entry()))
        store.foreignUpdate(fixedKey, to: .entry(try entry()))
        let known = record([], resolver: ResolverRecord(key: fixedKey, digest: try entry().digest, phase: .published))
        #expect(try Lifecycle.unrecorded(session: store.session(), records: [known]) == [stray])
        #expect(store.keys == [stray, fixedKey])
    }

    // MARK: Commit failures

    @Test("a failed commit stops at the last committed state")
    func commitFailures() throws {
        // Guard A's intent: nothing installed.
        let first = harness()
        first.journal.failAt = 0
        #expect(first.lifecycle.prepare(plan: plan, guards: [guardA, guardB]) == .advanced(.dnsFailed(.commitFailed)))
        #expect(first.table.installs == 0 && first.journal.record == nil)

        // Guard A's applied: its route is installed under an intent, so it is held, not deleted.
        let applied = harness()
        applied.journal.failAt = 1
        #expect(applied.lifecycle.prepare(plan: plan, guards: [guardA, guardB])
            == .advanced(.dnsFailedCleanupPending(.guardAmbiguous(guardA))))
        #expect(applied.table.rows == [GuardTableDouble.row(guardA)] && applied.journal.record == record([(guardA, .intent)]))

        // The resolver's published commit: the key and the guards stay.
        let resolver = try prepared()
        resolver.journal.failAt = resolver.journal.history.count + 1
        #expect(resolver.lifecycle.publish() == .advanced(.dnsFailedCleanupPending(.resolver(.commitFailed))))
        #expect(resolver.table.rows.count == 2 && resolver.journal.record?.resolver?.phase == .intent)
    }
}

// MARK: - Store restart (M3 D1f)

extension ResolverLifecycleTests {
    private var valid: Lifecycle.Revalidation { .init(attemptCurrent: true, routesIntact: true) }

    private func configured() throws -> Harness {
        let h = try published()
        try poll(h, 0)
        #expect(try poll(h, 120) == .advanced(.configured(readyAt: h.clock.at(130))))
        return h
    }

    /// Restarts configd and returns a counted session on the new generation.
    private func restart(_ h: Harness) -> CountingSession {
        h.store.restartConfigd()
        return CountingSession(h.store.session())
    }

    private var resolverRecord: ResolverRecord {
        get throws { ResolverRecord(key: fixedKey, digest: try entry().digest, phase: .published) }
    }

    @Test("a lost store keeps the record as committed and drops the live handle; only its origin decides what follows")
    func storeLostKeepsRecord() throws {
        let h = try configured()
        let before = h.journal.record
        #expect(h.lifecycle.storeLost() == .advanced(.storeLost(.publication)))
        #expect(h.lifecycle.label == .dnsFailed && h.lifecycle.key == nil && h.journal.record == before)
        #expect(h.lifecycle.storeLost() == .invalidInput)
        for refused in [harness(), try prepared()] { #expect(refused.lifecycle.storeLost() == .invalidInput) }
        #expect(try prepared().lifecycle.storeRestarted(session: h.session, revalidation: valid) == .invalidInput)
    }

    @Test("after a restart the prior key read absent is pruned and, with everything revalidated, re-adding is ready but not done")
    func restartToRepublishReady() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        let fresh = restart(h)
        #expect(h.lifecycle.storeRestarted(session: fresh, revalidation: valid) == .advanced(.republishReady))
        #expect(h.journal.record == record([(guardA, .applied), (guardB, .applied)]))
        #expect(fresh.adds == 0 && fresh.removes == 0 && h.table.rows.count == 2)
        #expect(h.lifecycle.label == .dnsFailed && !h.lifecycle.blocksRepublication)
    }

    @Test("a prior key still present after the restart is read only and held: never deleted, the record kept", arguments: [true, false])
    func presentKeyHeld(equal: Bool) throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        let fresh = restart(h)
        h.store.foreignUpdate(fixedKey, to: equal ? .entry(try entry()) : .unreadable)
        let hold: ResolverOwnership.Hold = equal ? .presentEqual : .unreadable
        #expect(h.lifecycle.storeRestarted(session: fresh, revalidation: valid) == .advanced(.dnsFailedCleanupPending(.resolver(hold))))
        #expect(try fresh.removes == 0 && h.journal.record?.resolver == resolverRecord && h.table.rows.count == 2)
    }

    @Test("an unavailable replacement session leaves the store lost; a later one finishes")
    func unavailableRetries() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        let first = restart(h)
        first.failReads = 1
        #expect(h.lifecycle.storeRestarted(session: first, revalidation: valid) == .advanced(.storeLost(.publication)))
        #expect(try h.journal.record?.resolver == resolverRecord)
        #expect(h.lifecycle.storeRestarted(session: CountingSession(h.store.session()), revalidation: valid) == .advanced(.republishReady))
    }

    @Test("a prune that does not commit holds with the record unchanged")
    func pruneCommitFails() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        h.journal.failAt = h.journal.history.count
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid)
            == .advanced(.dnsFailedCleanupPending(.resolver(.commitFailed))))
        #expect(try h.journal.record?.resolver == resolverRecord && h.table.rows.count == 2)
    }

    @Test("an attempt or routes that fail revalidation end in DNS failed with the guards kept; teardown then releases them",
          arguments: [(false, true), (true, false)])
    func revalidationFails(attemptCurrent: Bool, routesIntact: Bool) throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: .init(attemptCurrent: attemptCurrent, routesIntact: routesIntact))
            == .advanced(.dnsFailed(.storeLost)))
        #expect(h.table.rows.count == 2 && h.journal.record?.guards.count == 2)
        #expect(h.lifecycle.teardown() == .advanced(.tornDown))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("a guard that no longer reads back, or an unreadable dump, ends in DNS failed with the guards kept", arguments: [true, false])
    func guardChanged(removed: Bool) throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        let fresh = restart(h)
        if removed { h.table.take(guardA.prefix) } else { h.table.failDumps = 1 }
        #expect(h.lifecycle.storeRestarted(session: fresh, revalidation: valid) == .advanced(.dnsFailed(.guardChanged)))
        #expect(h.journal.record?.guards.count == 2 && h.journal.record?.resolver == nil)
    }

    @Test("a loss during the withdrawal only cleans up: DNS failed once the key is proven absent, never ready to re-add")
    func withdrawalCleansUp() throws {
        let h = try published()
        h.session.ignoreRemove = true
        #expect(h.lifecycle.deadlineReached(now: h.clock.at(10_000)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 1)))
        #expect(h.lifecycle.storeLost() == .advanced(.storeLost(.withdrawal)))
        #expect(h.lifecycle.label == .dnsFailed)
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.dnsFailed(.notReady)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("a loss during the withdrawal with the key present holds it")
    func withdrawalPresentHolds() throws {
        let h = try published()
        h.session.ignoreRemove = true
        _ = h.lifecycle.deadlineReached(now: h.clock.at(10_000))
        _ = h.lifecycle.storeLost()
        let fresh = restart(h)
        h.store.foreignUpdate(fixedKey, to: .unreadable)
        #expect(h.lifecycle.storeRestarted(session: fresh, revalidation: valid) == .advanced(.dnsFailedCleanupPending(.resolver(.unreadable))))
        #expect(h.table.rows.count == 2)
    }

    @Test("teardown asked while the store is lost latches cleanup only; the replacement session finishes it", arguments: [false, true])
    func teardownLatched(present: Bool) throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        #expect(h.lifecycle.teardown() == .advanced(.storeLost(.teardown)))
        #expect(h.lifecycle.label == .cleanupPending && h.session.removes == 0 && h.table.rows.count == 2)
        let fresh = restart(h)
        if present { h.store.foreignUpdate(fixedKey, to: .unreadable) }
        let expected: Lifecycle.State = present ? .teardownPending(.resolver(.unreadable)) : .tornDown
        #expect(h.lifecycle.storeRestarted(session: fresh, revalidation: valid) == .advanced(expected))
        #expect(h.table.rows.count == (present ? 2 : 0) && fresh.removes == 0)
    }

    @Test("a loss after teardown left something pending stays teardown and ends torn down")
    func teardownPendingOrigin() throws {
        let h = try configured()
        h.session.ignoreRemove = true
        guard case .advanced(.teardownPending) = h.lifecycle.teardown() else { Issue.record("expected teardown pending"); return }
        #expect(h.lifecycle.storeLost() == .advanced(.storeLost(.teardown)))
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.tornDown))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("a loss during DNS cleanup on a live tunnel ends in DNS failed, not torn down")
    func dnsCleanupOrigin() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        let fresh = restart(h)
        h.store.foreignUpdate(fixedKey, to: .unreadable)
        _ = h.lifecycle.storeRestarted(session: fresh, revalidation: valid)
        #expect(h.lifecycle.storeLost() == .advanced(.storeLost(.dnsCleanup)))
        #expect(h.lifecycle.label == .dnsFailedCleanupPending)
        let second = restart(h)
        #expect(h.lifecycle.storeRestarted(session: second, revalidation: valid) == .advanced(.dnsFailed(.storeLost)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("a second loss from ready-to-re-add only cleans up, even with everything revalidated")
    func secondLoss() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.republishReady))
        #expect(h.lifecycle.storeLost() == .advanced(.storeLost(.dnsCleanup)))
        #expect(h.lifecycle.label == .dnsFailedCleanupPending)
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.dnsFailed(.storeLost)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("a route loss while ready to re-add releases the guards and ends in DNS failed, with nothing recorded")
    func routeLostFromReady() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.republishReady))
        #expect(h.lifecycle.routeLost(now: h.clock.now) == .advanced(.dnsFailed(.routeLost)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("teardown from ready-to-re-add releases the guards")
    func teardownFromReady() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        _ = h.lifecycle.storeRestarted(session: restart(h), revalidation: valid)
        #expect(h.lifecycle.teardown() == .advanced(.tornDown))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }
}

// MARK: - Revocation (M3 D2c-2)

extension ResolverLifecycleTests {
    @Test("revoking a configured or published entry withdraws it and reports the revocation", arguments: [true, false])
    func revokeWithdraws(configured: Bool) throws {
        let h = try configured ? self.configured() : published()
        #expect(h.lifecycle.revoke(now: h.clock.at(3_000)) == .advanced(.dnsFailed(.activationRevoked)))
        #expect(h.store.keys.isEmpty && h.table.rows.isEmpty && h.journal.record == nil)
        #expect(h.lifecycle.revoke(now: h.clock.at(3_100)) == .invalidInput)
    }

    @Test("a revoked withdrawal that cannot confirm removal stays bounded and keeps the guards")
    func revokeUnconfirmed() throws {
        let h = try configured()
        h.session.ignoreRemove = true
        #expect(h.lifecycle.revoke(now: h.clock.at(3_000)) == .advanced(.withdrawing(startedAt: h.clock.at(3_000), checksDone: 1)))
        #expect(h.lifecycle.cleanupCheck(now: h.clock.at(5_500)) == .advanced(.withdrawing(startedAt: h.clock.at(3_000), checksDone: 2)))
        guard case .advanced(.dnsFailedCleanupPending) = h.lifecycle.cleanupCheck(now: h.clock.at(8_000)) else {
            Issue.record("expected cleanup pending"); return
        }
        #expect(h.table.rows.count == 2 && h.session.removes == 1)
    }

    @Test("revoking prepared guards rolls them back; nothing was published")
    func revokePrepared() throws {
        let h = try prepared()
        #expect(h.lifecycle.revoke(now: h.clock.base) == .advanced(.dnsFailed(.activationRevoked)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil && h.session.adds == 0)
    }

    @Test("revocation during a store loss latches cleanup only: a valid restart never reaches ready-to-re-add")
    func revokeDuringStoreLoss() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        #expect(h.lifecycle.revoke(now: h.clock.at(1_000)) == .advanced(.storeLost(.dnsCleanup)))
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.dnsFailed(.activationRevoked)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("revoking ready-to-re-add releases the guards")
    func revokeReady() throws {
        let h = try configured()
        _ = h.lifecycle.storeLost()
        _ = h.lifecycle.storeRestarted(session: restart(h), revalidation: valid)
        #expect(h.lifecycle.revoke(now: h.clock.at(1_000)) == .advanced(.dnsFailed(.activationRevoked)))
        #expect(h.table.rows.isEmpty && h.journal.record == nil)
    }

    @Test("revocation during a withdrawal or DNS cleanup only records the reason")
    func revokeDuringCleanup() throws {
        let h = try published()
        h.session.ignoreRemove = true
        _ = h.lifecycle.deadlineReached(now: h.clock.at(10_000))
        #expect(h.lifecycle.revoke(now: h.clock.at(10_100)) == .advanced(.withdrawing(startedAt: h.clock.at(10_000), checksDone: 1)))
        _ = h.lifecycle.storeLost()
        #expect(h.lifecycle.storeRestarted(session: restart(h), revalidation: valid) == .advanced(.dnsFailed(.activationRevoked)))
    }

    @Test("revocation is refused where nothing is published or teardown owns the cleanup")
    func revokeRefused() throws {
        #expect(harness().lifecycle.revoke(now: ContinuousClock.now) == .invalidInput)
        let torn = try configured()
        _ = torn.lifecycle.teardown()
        #expect(torn.lifecycle.revoke(now: torn.clock.base) == .invalidInput)
        let latched = try configured()
        _ = latched.lifecycle.storeLost()
        _ = latched.lifecycle.teardown()
        #expect(latched.lifecycle.revoke(now: latched.clock.base) == .invalidInput)
        #expect(latched.lifecycle.state == .storeLost(.teardown))
    }
}
