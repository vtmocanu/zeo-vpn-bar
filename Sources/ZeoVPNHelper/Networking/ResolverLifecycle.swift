import Foundation
import PrivilegedIPC
import VPNCore

/// M3, offline and unwired: one attempt's scoped resolver from its guards to
/// its removal. Nothing here is driven by the supervisor, writes the lease
/// journal or touches a real store or routing table; the publisher stays
/// held. Every step is an explicit call on the engine's serial owner; there
/// are no threads or timers.
///
/// The order follows the initial-publication decision (2026-11-25):
/// - Every guard the caller passes is installed and read back exactly before
///   the entry is published. A guard key that already holds any row, exact or
///   not, fails closed before anything is installed: nothing is published, no
///   guard is written and the foreign row is left alone. The guards must
///   cover exactly the advertised servers (`covers`), and a fresh dump taken
///   after the resolver's intent commit, immediately before the add, must
///   still read every guard back exactly.
/// - The 10 s deadline runs on the injected monotonic clock from the add's
///   return. Readiness is measurement 17's separated two-pass rule over
///   checkpoint polls bound to this publication; a later pass never counts.
/// - On a missed deadline the entry is withdrawn with up to three cleanup
///   checks (0, 2.5 and 5 s) and at most one delete. Guards stay until the
///   withdrawal is confirmed. Unconfirmed after the third check, the guards
///   and the record stay, and the state is **DNS failed · cleanup pending**.
///
/// Guard deletion follows `ProtectionCleanup`: only an `applied` guard that
/// reads back exactly is deleted; an `intent` or `removing` guard is pruned
/// when its key is empty and held otherwise. A match proves equality with
/// what the helper writes, never ownership on its own.
///
/// Only **DNS configured** can be produced. **New lookups protected** and
/// **DNS protected** stay off: see `newLookupsProtected` and `dnsProtected`.
final class ResolverLifecycle {
    /// From the add's return to the last instant a readiness poll may end.
    static let deadline: Duration = .seconds(10)
    /// The confirming pass starts at least this long after its run's anchor ended.
    static let separation: Duration = .milliseconds(100)
    /// A larger gap between consecutive poll starts breaks a run.
    static let maximumGap: Duration = .milliseconds(250)
    /// Polls closer than this are refused as invalid input.
    static let minimumSpacing: Duration = .milliseconds(50)
    /// When each cleanup check is due, from the withdrawal's start.
    static let cleanupChecks: [Duration] = [.zero, .milliseconds(2_500), .seconds(5)]
    /// One guard per usable server at most.
    static let maximumGuards = RouteSliceDNSPlan.maximumServers

    /// Held until acceptance results (b) and (c) cover every resolver API
    /// the label names (measurement 12i lacks (b) for `dscacheutil`).
    static let newLookupsProtected = false
    /// Held until production readiness in two environments (a), fail-closed
    /// withdrawal and detach (b) and established-stream confinement (c).
    static let dnsProtected = false

    enum Failure: Equatable, Sendable {
        /// A guard key already held a row, before or during the install.
        case foreignGuard
        /// A guard could not be observed before anything was installed.
        case guardUnobservable
        /// A guard install failed and its key was proven empty.
        case guardNotInstalled
        /// A record change could not be committed; nothing was left behind.
        case commitFailed
        /// The add collided or did not stick; nothing of ours remained.
        case publishFailed
        /// Readiness did not pass by the deadline; the entry was withdrawn.
        case notReady
        /// A verified guard was missing, changed or unreadable right before
        /// the add; nothing was published.
        case guardChanged
        /// The store's session was lost and the attempt or its routes could
        /// not be revalidated, or the entry was dropped during DNS cleanup.
        case storeLost
        /// The fixture activation that authorized publication was withdrawn,
        /// replaced, expired, or its owner is gone (M3 D2c-2).
        case activationRevoked
        /// Preparation stopped before a guard write or the add: a stop, the
        /// apply deadline or lost authorization (M3 D2c-2).
        case interrupted
        /// A configured entry's readback was absent, changed or unreadable
        /// (M3 D2c-2): withdrawn without deletion authority.
        case readbackLost
        /// A tunnel host route the guards depend on, a server's or a
        /// partner's, no longer stands: withdrawn, guards kept until then.
        case routeLost
    }

    /// Where a store-session loss happened, which bounds what may follow.
    enum Origin: Equatable, Sendable {
        /// Published or configured: only this origin may lead to
        /// `republishReady`. A loss from `republishReady` is `dnsCleanup`.
        case publication
        /// The bounded withdrawal after a missed deadline: cleanup only.
        case withdrawal
        /// DNS cleanup on a live tunnel: cleanup only, ending in `dnsFailed`.
        case dnsCleanup
        /// Teardown, or teardown asked while the store was lost: cleanup only,
        /// ending in `tornDown` or `teardownPending`.
        case teardown
    }

    /// Facts only the caller can establish after a store restart.
    struct Revalidation: Equatable, Sendable {
        /// This lifecycle's attempt is still the engine's live attempt.
        let attemptCurrent: Bool
        /// The attempt's tunnel and protection routes revalidated intact.
        let routesIntact: Bool
    }

    /// Why something is kept instead of removed.
    enum Hold: Equatable, Sendable {
        case resolver(ResolverOwnership.Hold)
        /// An `applied` guard whose key holds a row the helper did not write.
        case guardForeign(GuardRoute)
        /// An `intent` or `removing` guard with something at its key.
        case guardAmbiguous(GuardRoute)
        /// The dump could not be read.
        case guardUnobservable(GuardRoute)
        /// The delete was refused, or the key was not empty after it.
        case guardNotRemoved(GuardRoute)
        /// A record change could not be committed.
        case commitFailed
    }

    enum State: Equatable, Sendable {
        case idle
        case guardsReady
        case published(addedAt: ContinuousClock.Instant)
        case configured(readyAt: ContinuousClock.Instant)
        case withdrawing(startedAt: ContinuousClock.Instant, checksDone: Int)
        case dnsFailed(Failure)
        case dnsFailedCleanupPending(Hold)
        case tornDown
        /// Teardown could not confirm every removal; not a DNS failure.
        case teardownPending(Hold)
        /// The store's session was lost; the record is kept as committed and
        /// nothing can be removed until a replacement session is given.
        case storeLost(Origin)
        /// After a store restart: the prior key proven absent and pruned, the
        /// attempt, routes and guards revalidated. Re-adding stays held: no
        /// step publishes from here (M3 D1f).
        case republishReady
    }

    enum Label: Equatable, Sendable {
        case none
        case dnsConfigured
        case dnsFailed
        case dnsFailedCleanupPending
        /// Teardown left something it could not confirm removed.
        case cleanupPending
    }

    enum Step: Equatable, Sendable {
        case advanced(State)
        /// A cleanup check called before it is due; nothing changed.
        case notDue
        /// Refused in this state or with this input; nothing changed.
        case invalidInput
    }

    enum RecoveryOutcome: Equatable, Sendable {
        /// Every recorded resolver and guard was proven absent or removed.
        case cleared
        /// The record as last committed, with the first reason it is kept.
        case held(ResolverLifecycleRecord?, Hold)
    }

    typealias Commit = (ResolverLifecycleRecord?) throws -> Void

    let attempt: AttemptID
    let tunnelIndex: UInt32
    private var session: ResolverStoreSession
    private let guardTable: ResolverGuardTable
    private let commit: Commit
    private let now: () -> ContinuousClock.Instant
    private let makeKey: () -> ResolverKey

    private(set) var state: State = .idle
    /// The last committed record; nil when nothing is recorded.
    private(set) var record: ResolverLifecycleRecord?
    private(set) var entry: ResolverEntry?
    private(set) var guards: [GuardRoute] = []
    private var publication: ResolverPublication?
    private var lastPollStart: ContinuousClock.Instant?
    private var run: (anchorEnd: ContinuousClock.Instant, lastStart: ContinuousClock.Instant)?
    /// Authorization was revoked: every later withdrawal or cleanup reports
    /// it, and nothing may publish again.
    private var revoked = false
    /// A configured readback drifted: the withdrawal's end reason.
    private var readbackDrift = false
    private var routeGone = false
    /// Polls whose evidence was accepted for grading (M3 D2c-2), so a
    /// driver's refusal of late or unauthorized evidence is observable.
    private(set) var acceptedPolls = 0
    /// The first failure, kept through cleanup (M3 D3c diagnostics). Nil
    /// until one is known; a store loss is attributed when it resolves.
    private(set) var firstFailure: Failure?
    /// The resolver add returned success, even if its readback or commit
    /// then failed.
    private(set) var added = false
    /// The last graded poll's result: nil before any; empty when it passed.
    private(set) var lastPollReasons: Set<DNSConfiguredCheckpoint.Reason>?

    init(attempt: AttemptID, tunnelIndex: UInt32, session: ResolverStoreSession, guardTable: ResolverGuardTable,
         commit: @escaping Commit, now: @escaping () -> ContinuousClock.Instant,
         makeKey: @escaping () -> ResolverKey = ResolverKey.random) {
        self.attempt = attempt; self.tunnelIndex = tunnelIndex; self.session = session; self.guardTable = guardTable
        self.commit = commit; self.now = now; self.makeKey = makeKey
    }

    var label: Label {
        switch state {
        case .idle, .guardsReady, .published, .withdrawing, .tornDown: .none
        case .configured: .dnsConfigured
        case .dnsFailed, .republishReady, .storeLost(.publication), .storeLost(.withdrawal): .dnsFailed
        case .dnsFailedCleanupPending, .storeLost(.dnsCleanup): .dnsFailedCleanupPending
        case .teardownPending, .storeLost(.teardown): .cleanupPending
        }
    }

    /// While a resolver record is held, a conflicting entry must not be
    /// published until reconciliation proves the key absent.
    var blocksRepublication: Bool { record?.resolver != nil }

    /// Over with nothing left: the entry and every guard are proven gone, the
    /// journal says so too, and no step leads back from here.
    var isOverAndClean: Bool {
        guard record == nil else { return false }
        return switch state {
        case .dnsFailed, .tornDown: true
        default: false
        }
    }

    /// The current publication's key, once published.
    var key: ResolverKey? { publication?.record.key }

    // MARK: Guards

    /// Installs and verifies every guard. A guard key that holds anything
    /// before the install fails closed with nothing written.
    /// `proceed` is asked after each guard's intent commit, immediately
    /// before its write; false drops that unused intent, rolls back what
    /// this preparation wrote and ends in `.interrupted`.
    func prepare(plan: RouteSliceDNSPlan.Plan, guards: [GuardRoute],
                 proceed: () -> Bool = { true }) -> Step {
        guard state == .idle, record == nil, plan.publishes, !guards.isEmpty, guards.count <= Self.maximumGuards,
              (1...UInt32(UInt16.max)).contains(tunnelIndex), Self.covers(guards, servers: plan.servers),
              // No `InterfaceName`: the slice contract (measurement 9b).
              let entry = try? ResolverEntry(servers: plan.servers, matchDomains: plan.matchDomains, interfaceName: nil)
        else { return .invalidInput }
        self.entry = entry
        self.guards = guards

        // One complete dump before any write: a row at any guard key is foreign.
        guard let rows = try? guardTable.readRoutes() else { return finish(.dnsFailed(.guardUnobservable)) }
        if guards.contains(where: { GuardRouteMatcher.observe($0, in: rows) != .absent }) {
            return finish(.dnsFailed(.foreignGuard))
        }

        for route in guards {
            guard save(route, .intent) else { return rollBack(.commitFailed, held: nil) }
            guard proceed() else {
                // Nothing was written at this key, so the intent is ours to drop.
                guard save(route, nil) else { return rollBack(.interrupted, held: .commitFailed) }
                return rollBack(.interrupted, held: nil)
            }
            do {
                try guardTable.install(route)
            } catch .exists {
                // A route add never replaces: ours was not written, so the intent is ours to drop.
                guard save(route, nil) else { return rollBack(.foreignGuard, held: .commitFailed) }
                return rollBack(.foreignGuard, held: nil)
            } catch {
                // The add may or may not have happened: decide by a fresh dump.
                switch observe(route) {
                case .absent?:
                    guard save(route, nil) else { return rollBack(.guardNotInstalled, held: .commitFailed) }
                    return rollBack(.guardNotInstalled, held: nil)
                case nil: return rollBack(.guardNotInstalled, held: .guardUnobservable(route))
                default: return rollBack(.guardNotInstalled, held: .guardAmbiguous(route))
                }
            }
            switch observe(route) {
            case .matching?:
                guard save(route, .applied) else { return rollBack(.commitFailed, held: .guardAmbiguous(route)) }
            case nil: return rollBack(.guardNotInstalled, held: .guardUnobservable(route))
            // The key holds our add and something else, or a changed row: never deleted.
            default: return rollBack(.foreignGuard, held: .guardAmbiguous(route))
            }
        }
        return finish(.guardsReady)
    }

    /// The guard set fits the servers: unique by prefix, every server IPv4
    /// (the only family this guard shape covers) and inside some guard, and
    /// every guard covering at least one server. One `/31` may cover two.
    static func covers(_ guards: [GuardRoute], servers: [IPAddressLiteral]) -> Bool {
        guard Set(guards.map(\.prefix)).count == guards.count, servers.allSatisfy({ $0.family == .ipv4 }) else { return false }
        let covering = { (route: GuardRoute, server: IPAddressLiteral) in RoutePrefixArithmetic.contains(route.prefix, address: server) }
        return servers.allSatisfy { server in guards.contains { covering($0, server) } }
            && guards.allSatisfy { route in servers.contains { covering(route, $0) } }
    }

    /// Releases every guard this lifecycle recorded, newest first. With
    /// nothing left recorded it reports the failure; otherwise the reason
    /// the caller saw first, or the first hold of the release.
    private func rollBack(_ failure: Failure, held: Hold?) -> Step {
        let released = releaseGuards()
        guard record != nil else { return finish(.dnsFailed(failure)) }
        return failPending(failure, held ?? released ?? .commitFailed)
    }

    private func releaseGuards() -> Hold? {
        var first: Hold?
        for guardRecord in (record?.guards ?? []).reversed() {
            if let hold = Self.release(guardRecord, table: guardTable, save: save) { first = first ?? hold }
        }
        return first
    }

    /// One guard record, as `ProtectionCleanup` treats a protection route.
    private static func release(_ guardRecord: GuardRecord, table: ResolverGuardTable,
                                save: (GuardRoute, GuardRecord.Phase?) -> Bool) -> Hold? {
        let route = guardRecord.route
        guard let seen = observe(route, table: table) else { return .guardUnobservable(route) }
        switch (guardRecord.phase, seen) {
        case (_, .absent):
            return save(route, nil) ? nil : .commitFailed
        case (.applied, .matching):
            guard save(route, .removing) else { return .commitFailed }
            // Re-read after the commit: the row may have been replaced meanwhile.
            switch observe(route, table: table) {
            case .matching?: break
            case .absent?: return save(route, nil) ? nil : .commitFailed
            case .foreign?: return .guardAmbiguous(route)
            case nil: return .guardUnobservable(route)
            }
            do { try table.remove(route) } catch { return .guardNotRemoved(route) }
            guard let after = observe(route, table: table) else { return .guardUnobservable(route) }
            guard after == .absent else { return .guardNotRemoved(route) }
            return save(route, nil) ? nil : .commitFailed
        case (.applied, .foreign):
            return .guardForeign(route)
        case (.intent, _), (.removing, _):
            return .guardAmbiguous(route)
        }
    }

    private func observe(_ route: GuardRoute) -> ProtectionRouteObservation? { Self.observe(route, table: guardTable) }

    private static func observe(_ route: GuardRoute, table: ResolverGuardTable) -> ProtectionRouteObservation? {
        GuardRouteMatcher.observe(route, in: try? table.readRoutes())
    }

    // MARK: Publication

    /// Publishes the entry under a fresh key once every guard is verified. A
    /// collision is reported, never retried.
    /// `proceed` is asked after the resolver intent commit, immediately
    /// before the add; false skips the add and ends in `.interrupted`.
    func publish(proceed: () -> Bool = { true }) -> Step {
        guard state == .guardsReady, let entry = self.entry else { return .invalidInput }
        var addedAt: ContinuousClock.Instant?
        var refused = false, interrupted = false
        // A fresh complete dump after the intent commit, immediately before
        // the add: every guard must still read back exactly.
        let outcome = ResolverOwnership.publish(makeKey(), entry, session: session, commit: commitResolver,
            beforeAdd: {
                let rows = try? guardTable.readRoutes()
                refused = !guards.allSatisfy { GuardRouteMatcher.observe($0, in: rows) == .matching }
                guard !refused else { return false }
                // Last, after the dump: nothing that can block runs between
                // this check and the add.
                guard proceed() else { interrupted = true; return false }
                return true
            },
            onAdded: { addedAt = now(); self.added = true })
        switch outcome {
        case .published(let handle):
            guard let addedAt else { preconditionFailure("a publication always follows a returned add") }
            publication = handle
            return finish(.published(addedAt: addedAt))
        case .held(nil, .addRefused):
            return rollBack(interrupted ? .interrupted : .guardChanged, held: nil)
        case .held(_?, let hold) where refused || interrupted:
            // No add happened, but the unused intent could not be cleared.
            return rollBack(interrupted ? .interrupted : .guardChanged, held: .resolver(hold))
        case .pruned, .held(nil, _):
            // Nothing of ours is recorded at the key: the guards go.
            return rollBack(.publishFailed, held: nil)
        case .held(_?, let hold):
            return failPending(.publishFailed, .resolver(hold))
        }
    }

    /// One checkpoint poll. The evidence must be for this publication, its
    /// entry, its guards and its tunnel; anything else is refused and leaves
    /// the run untouched.
    func poll(_ evidence: DNSConfiguredCheckpoint.Evidence, start: ContinuousClock.Instant, end: ContinuousClock.Instant) -> Step {
        guard case .published(let addedAt) = state, let key = self.key, let entry = self.entry,
              evidence.publication == .init(attempt: attempt, key: key), evidence.expected == entry,
              evidence.requiredGuards.count == guards.count, Set(evidence.requiredGuards) == Set(guards),
              evidence.tunnelInterfaceIndex == tunnelIndex, start >= addedAt, end >= start
        else { return .invalidInput }
        if let lastPollStart, start < lastPollStart + Self.minimumSpacing { return .invalidInput }
        defer { lastPollStart = start }
        acceptedPolls += 1

        let result = DNSConfiguredCheckpoint.evaluate(evidence)
        guard case .notConfigured(let reasons) = result else {
            lastPollReasons = []
            return gradePass(start: start, end: end, addedAt: addedAt)
        }
        lastPollReasons = reasons
        run = nil
        return .advanced(state)
    }

    private func gradePass(start: ContinuousClock.Instant, end: ContinuousClock.Instant,
                           addedAt: ContinuousClock.Instant) -> Step {
        if let current = run, start - current.lastStart <= Self.maximumGap {
            // A pass after the deadline is never readiness.
            if start >= current.anchorEnd + Self.separation, end <= addedAt + Self.deadline {
                run = nil
                return finish(.configured(readyAt: end))
            }
            run = (current.anchorEnd, start)
        } else {
            // No run, or a gap broke it: this pass anchors the next one.
            run = (end, start)
        }
        return .advanced(state)
    }

    // MARK: Withdrawal

    /// The deadline passed without readiness: starts the bounded withdrawal
    /// and runs its first cleanup check.
    func deadlineReached(now instant: ContinuousClock.Instant) -> Step {
        guard case .published(let addedAt) = state, instant >= addedAt + Self.deadline else { return .invalidInput }
        latch(.notReady)
        state = .withdrawing(startedAt: instant, checksDone: 0)
        return cleanupCheck()
    }

    /// The second and third cleanup checks, when due.
    func cleanupCheck(now instant: ContinuousClock.Instant) -> Step {
        guard case .withdrawing(let startedAt, let done) = state, (1..<Self.cleanupChecks.count).contains(done)
        else { return .invalidInput }
        guard instant >= startedAt + Self.cleanupChecks[done] else { return .notDue }
        return cleanupCheck()
    }

    private func cleanupCheck() -> Step {
        guard case .withdrawing(let startedAt, let done) = state, let publication = self.publication else { return .invalidInput }
        // At most one delete: the handle stops authorizing deletes once one was attempted.
        switch ResolverOwnership.remove(publication, session: session, commit: commitResolver) {
        case .pruned:
            self.publication = nil
            if let hold = releaseGuards() { return failPending(withdrawalReason, hold) }
            return finish(.dnsFailed(withdrawalReason))
        case .held(_, let hold):
            if done + 1 == Self.cleanupChecks.count { return failPending(withdrawalReason, .resolver(hold)) }
            return finish(.withdrawing(startedAt: startedAt, checksDone: done + 1))
        case .published:
            preconditionFailure("removal never publishes")
        }
    }

    private var withdrawalReason: Failure {
        revoked ? .activationRevoked : readbackDrift ? .readbackLost : routeGone ? .routeLost : .notReady
    }

    /// A transport reconnect finished (M3 D2c-2): passes graded before it
    /// never pair with passes after it.
    func resetReadiness() {
        run = nil
    }

    /// A configured entry's readback was absent, changed or unreadable (M3
    /// D2c-2). Deletion authority ends first, for good: the bounded
    /// withdrawal then only reads, prunes on proven absence and holds
    /// anything present, even our own bytes; the guards stay until absence
    /// is committed.
    func readbackLost(now instant: ContinuousClock.Instant) -> Step {
        guard case .configured = state, let publication else { return .invalidInput }
        publication.revokeDeletion()
        readbackDrift = true
        latch(.readbackLost)
        state = .withdrawing(startedAt: instant, checksDone: 0)
        return cleanupCheck()
    }

    /// A host route the guards depend on is gone or changed while published
    /// or configured: the bounded withdrawal starts, with deletion authority.
    func routeLost(now instant: ContinuousClock.Instant) -> Step {
        switch state {
        case .published, .configured: break
        default: return .invalidInput
        }
        routeGone = true
        run = nil
        latch(.routeLost)
        state = .withdrawing(startedAt: instant, checksDone: 0)
        return cleanupCheck()
    }

    /// Authorization was lost (M3 D2c-2): published or configured starts the
    /// bounded withdrawal; prepared guards roll back; a store loss during
    /// publication latches cleanup only; ready-to-re-add releases its guards.
    /// Withdrawal and DNS cleanup already under way only record the reason.
    func revoke(now instant: ContinuousClock.Instant) -> Step {
        switch state {
        case .published, .configured:
            revoked = true
            run = nil
            latch(.activationRevoked)
            state = .withdrawing(startedAt: instant, checksDone: 0)
            return cleanupCheck()
        case .guardsReady:
            revoked = true
            return rollBack(.activationRevoked, held: nil)
        case .republishReady:
            revoked = true
            if let hold = releaseGuards() { return failPending(.activationRevoked, hold) }
            return finish(.dnsFailed(.activationRevoked))
        case .storeLost(.publication):
            revoked = true
            return finish(.storeLost(.dnsCleanup))
        case .withdrawing, .storeLost(.withdrawal), .storeLost(.dnsCleanup):
            revoked = true
            return .advanced(state)
        case .idle, .dnsFailed, .dnsFailedCleanupPending, .tornDown, .teardownPending, .storeLost(.teardown):
            return .invalidInput
        }
    }

    // MARK: Teardown

    /// Removes the entry first, then the guards once it is proven gone.
    /// While the store is lost it only latches teardown: a later replacement
    /// session finishes it.
    func teardown() -> Step {
        switch state {
        case .storeLost:
            return finish(.storeLost(.teardown))
        case .guardsReady, .published, .configured, .withdrawing, .dnsFailedCleanupPending, .teardownPending, .republishReady: break
        case .dnsFailed where record != nil: break
        case .idle, .dnsFailed, .tornDown:
            return record == nil ? finish(.tornDown) : .invalidInput
        }
        if let resolver = record?.resolver {
            let outcome: ResolverOwnership.Outcome
            if let publication = self.publication {
                outcome = ResolverOwnership.remove(publication, session: session, commit: commitResolver)
            } else {
                // No live handle: only proven absence may clear the record.
                outcome = ResolverOwnership.recover(resolver, session: session, commit: commitResolver)
            }
            guard outcome == .pruned else {
                if case .held(_, let hold) = outcome { return finish(.teardownPending(.resolver(hold))) }
                preconditionFailure("removal never publishes")
            }
            publication = nil
        }
        if let hold = releaseGuards() { return finish(.teardownPending(hold)) }
        return finish(.tornDown)
    }

    // MARK: Evidence and session (M3 D2c-2)

    /// The live publication and a fresh read of its key: nil when nothing
    /// is published through this session.
    func readPublication() -> (publication: DNSConfiguredCheckpoint.Publication,
                               value: Result<ResolverStoreValue, ResolverStoreError>)? {
        guard let key else { return nil }
        let value: Result<ResolverStoreValue, ResolverStoreError>
        do { value = .success(try session.read(key)) } catch { value = .failure(error) }
        return (.init(attempt: attempt, key: key), value)
    }

    /// Closes the current session once its owner is done with it: a
    /// temporary value it still holds goes with it.
    func closeSession() {
        session.close()
    }

    // MARK: Store restart

    /// The store's session was lost (the caller saw `.sessionInvalid`). The
    /// live handle goes with it; the record stays exactly as committed.
    func storeLost() -> Step {
        let origin: Origin
        switch state {
        case .published, .configured: origin = .publication
        // A second loss after a restart never reopens publication.
        case .republishReady: origin = .dnsCleanup
        case .withdrawing: origin = .withdrawal
        case .dnsFailedCleanupPending: origin = .dnsCleanup
        case .dnsFailed where record != nil: origin = .dnsCleanup
        case .teardownPending: origin = .teardown
        case .idle, .guardsReady, .dnsFailed, .tornDown, .storeLost: return .invalidInput
        }
        publication = nil
        run = nil
        lastPollStart = nil
        return finish(.storeLost(origin))
    }

    /// The publication can no longer be re-added (its attempt or routes did
    /// not revalidate) while the store is lost (M3 D2c-2): latches cleanup
    /// only, so the restart proves the old key absent and releases the
    /// guards instead of stopping short of them.
    func abandonRepublish() -> Step {
        guard case .storeLost(.publication) = state else { return .invalidInput }
        return finish(.storeLost(.dnsCleanup))
    }

    /// A replacement session after a store loss. The prior key is only read,
    /// never deleted: pruned on proven absence, held otherwise. Guards stay
    /// until that absence is committed. Cleanup origins only clean up; only a
    /// publication origin, with the attempt, routes and every guard
    /// revalidated, reaches `republishReady`.
    func storeRestarted(session replacement: ResolverStoreSession, revalidation: Revalidation) -> Step {
        guard case .storeLost(let origin) = state else { return .invalidInput }
        session = replacement
        let cleanupFailure: Failure = origin == .withdrawal ? withdrawalReason : revoked ? .activationRevoked : .storeLost
        if let resolver = record?.resolver {
            switch ResolverOwnership.recover(resolver, session: session, commit: commitResolver) {
            case .pruned: break
            case .held(_, .storeUnavailable):
                // Nothing is known yet: a later replacement session retries.
                return .advanced(state)
            case .held(_, let hold):
                return origin == .teardown ? finish(.teardownPending(.resolver(hold))) : failPending(cleanupFailure, .resolver(hold))
            case .published:
                preconditionFailure("recovery never publishes")
            }
        }
        switch origin {
        case .teardown:
            if let hold = releaseGuards() { return finish(.teardownPending(hold)) }
            return finish(.tornDown)
        case .withdrawal, .dnsCleanup:
            if let hold = releaseGuards() { return failPending(cleanupFailure, hold) }
            return finish(.dnsFailed(cleanupFailure))
        case .publication:
            guard revalidation.attemptCurrent, revalidation.routesIntact else { return finish(.dnsFailed(.storeLost)) }
            let rows = try? guardTable.readRoutes()
            guard guards.allSatisfy({ GuardRouteMatcher.observe($0, in: rows) == .matching }) else {
                return finish(.dnsFailed(.guardChanged))
            }
            return finish(.republishReady)
        }
    }

    // MARK: Recovery

    /// Startup, for one committed record: the resolver as
    /// `ResolverOwnership.recover` treats it (never deleted), then, only once
    /// it is proven absent, the guards as `ProtectionCleanup` treats routes.
    static func recover(_ record: ResolverLifecycleRecord, session: ResolverStoreSession, guardTable: ResolverGuardTable,
                        commit: Commit) -> RecoveryOutcome {
        var current: ResolverLifecycleRecord? = record
        func store(_ next: ResolverLifecycleRecord) throws {
            let stored: ResolverLifecycleRecord? = next.isEmpty ? nil : next
            try commit(stored)
            current = stored
        }
        func save(_ route: GuardRoute, _ phase: GuardRecord.Phase?) -> Bool {
            guard var next = current else { return false }
            next.set(route, phase)
            do { try store(next) } catch { return false }
            return true
        }
        if let resolver = record.resolver {
            let outcome = ResolverOwnership.recover(resolver, session: session) { next in
                var updated = current ?? .init(guards: [], resolver: nil)
                updated.resolver = next
                try store(updated)
            }
            switch outcome {
            case .pruned: break
            case .held(_, let hold): return .held(current, .resolver(hold))
            case .published: preconditionFailure("recovery never publishes")
            }
        }
        var first: Hold?
        for guardRecord in record.guards.reversed() {
            if let hold = release(guardRecord, table: guardTable, save: save) { first = first ?? hold }
        }
        if let first { return .held(current, first) }
        return current == nil ? .cleared : .held(current, .commitFailed)
    }

    /// Helper-prefixed keys no record names: reported, never deleted.
    static func unrecorded(session: ResolverStoreSession, records: [ResolverLifecycleRecord]) throws(ResolverStoreError) -> [ResolverKey] {
        try ResolverOwnership.unrecorded(session: session, records: records.compactMap(\.resolver))
    }

    // MARK: Records

    /// Keeps the first known cause: a later revocation, store loss or
    /// teardown never replaces it.
    private func latch(_ failure: Failure) {
        firstFailure = firstFailure ?? failure
    }

    private func finish(_ next: State) -> Step {
        if case .dnsFailed(let failure) = next { latch(failure) }
        state = next
        return .advanced(next)
    }

    /// DNS cleanup is left pending: the failure that led there is kept first.
    private func failPending(_ failure: Failure, _ hold: Hold) -> Step {
        latch(failure)
        return finish(.dnsFailedCleanupPending(hold))
    }

    private func store(_ next: ResolverLifecycleRecord) throws {
        let stored: ResolverLifecycleRecord? = next.isEmpty ? nil : next
        try commit(stored)
        record = stored
    }

    private func save(_ route: GuardRoute, _ phase: GuardRecord.Phase?) -> Bool {
        var next = record ?? .init(guards: [], resolver: nil)
        next.set(route, phase)
        do { try store(next) } catch { return false }
        return true
    }

    /// `ResolverOwnership`'s commit, applied to this record's resolver part.
    private func commitResolver(_ resolver: ResolverRecord?) throws {
        var next = record ?? .init(guards: [], resolver: nil)
        next.resolver = resolver
        try store(next)
    }
}

/// One attempt's durable state: its guards, each with its own phase, and its
/// resolver record. Committed before every mutation it covers.
struct ResolverLifecycleRecord: Equatable, Sendable {
    var guards: [GuardRecord]
    var resolver: ResolverRecord?

    var isEmpty: Bool { guards.isEmpty && resolver == nil }

    /// Sets a guard's phase (appending it when new), or drops it with nil.
    mutating func set(_ route: GuardRoute, _ phase: GuardRecord.Phase?) {
        let index = guards.firstIndex { $0.route == route }
        switch (index, phase) {
        case (let index?, let phase?): guards[index] = .init(route: route, phase: phase)
        case (let index?, nil): guards.remove(at: index)
        case (nil, let phase?): guards.append(.init(route: route, phase: phase))
        case (nil, nil): break
        }
    }
}

struct GuardRecord: Equatable, Sendable {
    enum Phase: String, Codable, Equatable, Sendable { case intent, applied, removing }
    let route: GuardRoute
    let phase: Phase
}

enum GuardTableError: Error, Equatable {
    /// A row already holds the key; a route add never replaces.
    case exists
    /// The kernel refused the request.
    case refused
    /// The call failed; nothing is known about its effect.
    case unavailable
}

/// The seam over the routing table for loopback reject guards, which a
/// `RouteRequest` cannot express. Production wiring comes with the publisher.
protocol ResolverGuardTable: Sendable {
    /// A complete IPv4 dump; throws rather than return a partial one.
    func readRoutes() throws -> [KernelRoute]
    func install(_ route: GuardRoute) throws(GuardTableError)
    func remove(_ route: GuardRoute) throws(GuardTableError)
}
