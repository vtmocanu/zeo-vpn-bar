import Foundation
import PrivilegedIPC
import VPNCore

/// M2: the helper-wide serial network section and the ownership table it
/// guards. Every route-slice plan, apply and release runs inside the section,
/// one transaction at a time.
///
/// It is a lock, not a Swift actor: the engine pipeline runs on synchronous
/// per-engine threads, and an actor would force async hops into blocking
/// code. Lock order: the network section first, then the supervisor lock,
/// then the coordinator lock (each ledger call). Never enter the section
/// while holding either of the others, and never reap, sweep or poll for an
/// interface's absence inside it; those run first on the engine thread.
///
/// The table is memory only: tunnel routes go with their interface, and
/// protections stay journaled under their holder's engine record. A helper
/// start begins with an empty table, since no engine survives a restart;
/// records kept by recovery stay in the journal, where every plan treats
/// their rows as helper-owned and never as anyone's ownership.
final class NetworkOwnership: @unchecked Sendable {
    /// One connected lease, recorded when its first apply commits.
    struct Lease: Equatable, Sendable {
        let leaseID: LeaseID
        let attemptID: AttemptID
        let tunnelIndex: UInt32
        let metadata: EngineNetworkMetadata
        /// The ranges its user leaves out: a takeover keeps to them too.
        let leftOutRoutes: [IPPrefix]
        /// The ranges its user adds, kept the same way.
        let addedRoutes: [IPPrefix]
        /// Connection order, assigned at commit; earlier leases rank first.
        let order: UInt64
        /// Routes left out of this attempt, at its connect or later, because
        /// a local network holds their range: only `restore` adds them. Exact routes only: a
        /// wider one may still come, except while the local network inside
        /// it lacks its own route (`apply`).
        var withheld: Set<IPPrefix> = []
        /// Routes whose delete could not be read back yet.
        var withdrawing: Set<RouteRequest> = []
        /// Routes a local network held at the last look, with the networks.
        var sighted: [RouteRequest: Set<LocalNetwork>] = [:]
        /// Withheld ranges that no local network held at the last look.
        var vacated: Set<IPPrefix> = []

        var hosts: [IPAddressLiteral] { [metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 } }
        var live: RouteSlicePlan.LiveLease { .init(leaseID: leaseID, gatewayAddress: metadata.gatewayAddress) }
    }

    /// A route-slice lease admitted but not connected yet: its gateway is
    /// live from `engine.start`, and it may hold its gateway's protection.
    struct Connecting: Equatable, Sendable {
        let leaseID: LeaseID
        let attemptID: AttemptID
        /// Nil when the interface index could not be read at admission.
        let tunnelIndex: UInt32?
        let gateway: IPAddressLiteral

        var live: RouteSlicePlan.LiveLease { .init(leaseID: leaseID, gatewayAddress: gateway) }
    }

    struct Table: Equatable, Sendable {
        /// Connected leases in connection order.
        private(set) var leases: [Lease] = []
        /// Admitted leases still connecting, in admission order.
        private(set) var connecting: [Connecting] = []
        /// Installed tunnel routes with their owners, and installed
        /// protections (phase `applied`, as journaled under the holder) with
        /// their references. The same shape the plans take.
        var view: RouteSlicePlan.OwnershipView = .empty
        /// Protected addresses that the kernel routes into a helper tunnel
        /// although the Mac has another way, with the attempt whose look saw it
        /// first (`follow`).
        var exposed: [IPAddressLiteral: NetworkOwnership.Attempt] = [:]
        private var nextOrder: UInt64 = 0

        func lease(_ leaseID: LeaseID) -> Lease? { leases.first { $0.leaseID == leaseID } }

        /// The attempt the table holds for a connected or connecting lease.
        func attempt(of leaseID: LeaseID) -> AttemptID? {
            lease(leaseID)?.attemptID ?? connecting.first { $0.leaseID == leaseID }?.attemptID
        }

        /// Every live lease: the connected ones in connection order, then the
        /// connecting ones in admission order.
        var live: [RouteSlicePlan.LiveLease] { leases.map(\.live) + connecting.map(\.live) }

        /// Every attempt the table accounts for, connected or connecting.
        var attempts: Set<NetworkOwnership.Attempt> {
            Set(leases.map { .init(leaseID: $0.leaseID, attemptID: $0.attemptID) }
                + connecting.map { .init(leaseID: $0.leaseID, attemptID: $0.attemptID) })
        }

        /// Helper tunnels of every lease in the table whose index is known.
        var tunnelIndices: Set<UInt32> { Set(leases.map(\.tunnelIndex) + connecting.compactMap(\.tunnelIndex)) }

        /// The context for planning `leaseID`: every live lease (connected,
        /// then connecting), then the planned lease when it is not one of
        /// them yet.
        func context(planning leaseID: LeaseID, gateway: IPAddressLiteral) -> RouteSlicePlan.CrossLeaseContext {
            var live = self.live
            if !live.contains(where: { $0.leaseID == leaseID }) { live.append(.init(leaseID: leaseID, gatewayAddress: gateway)) }
            return .init(leases: live, ownership: view)
        }

        /// Records a successful connect apply: the lease, its installed
        /// tunnel routes, and the protections its plan installed or shared.
        /// Protections it already holds (its admission's) are kept.
        mutating func commitConnect(leaseID: LeaseID, attemptID: AttemptID, tunnelIndex: UInt32, metadata: EngineNetworkMetadata,
                                    leftOutRoutes: [IPPrefix], addedRoutes: [IPPrefix], report: RouteSliceApplier.Report) {
            leases.removeAll { $0.leaseID == leaseID }
            connecting.removeAll { $0.leaseID == leaseID }
            view.tunnelRoutes.removeAll { $0.owner == leaseID }
            leases.append(.init(leaseID: leaseID, attemptID: attemptID, tunnelIndex: tunnelIndex, metadata: metadata,
                                leftOutRoutes: leftOutRoutes, addedRoutes: addedRoutes, order: nextOrder,
                                withheld: report.plan.localRanges))
            nextOrder += 1
            view.tunnelRoutes += report.installed.map { .init(owner: leaseID, route: $0) }
            view.tunnelRoutes += report.dnsServerRoutes.map { .init(owner: leaseID, route: $0, dnsServer: true) }
            guard let cross = report.plan.crossLease else { return }
            adopt(repointed: cross.repoints, planned: true)
            adopt(shared: cross.sharedProtections, new: cross.newProtections)
        }

        /// Host routes for DNS servers that the connected attempt added after
        /// its connect.
        mutating func addDNSServerRoutes(_ routes: [RouteRequest], leaseID: LeaseID, attemptID: AttemptID) {
            guard lease(leaseID)?.attemptID == attemptID else { return }
            view.tunnelRoutes += routes.map { .init(owner: leaseID, route: $0, dnsServer: true) }
        }

        /// A connect apply that succeeded but whose publication was refused
        /// (a stop, an outcome or the deadline at that boundary): its
        /// verified tunnel routes, re-points and protections are tracked, so
        /// its teardown's release decides them by need, but the lease stays
        /// connecting. Only a published lease is connected, and only a
        /// connected lease ever takes anything over.
        mutating func trackUnpublished(leaseID: LeaseID, attemptID: AttemptID, tunnelIndex: UInt32, gateway: IPAddressLiteral,
                                       report: RouteSliceApplier.Report) {
            leases.removeAll { $0.leaseID == leaseID }
            view.tunnelRoutes.removeAll { $0.owner == leaseID }
            let entry = Connecting(leaseID: leaseID, attemptID: attemptID, tunnelIndex: tunnelIndex, gateway: gateway)
            if let index = connecting.firstIndex(where: { $0.leaseID == leaseID }) { connecting[index] = entry } else { connecting.append(entry) }
            view.tunnelRoutes += report.installed.map { .init(owner: leaseID, route: $0) }
            view.tunnelRoutes += report.dnsServerRoutes.map { .init(owner: leaseID, route: $0, dnsServer: true) }
            guard let cross = report.plan.crossLease else { return }
            adopt(repointed: cross.repoints, planned: true)
            adopt(shared: cross.sharedProtections, new: cross.newProtections)
        }

        /// Verified re-points: each record the table holds as `current` now
        /// holds the target as `applied`, with the plan's references when
        /// `planned` (a committed apply) and its own otherwise (an apply that
        /// failed after them). A record no longer `current` is left alone.
        mutating func adopt(repointed: [RouteSlicePlan.CrossLeasePlan.Repoint], planned: Bool) {
            for repoint in repointed {
                guard let index = view.protections.firstIndex(where: { $0.record == repoint.current }) else { continue }
                let installed = view.protections[index]
                view.protections[index] = .init(holder: installed.holder, record: repoint.applied,
                                                references: planned ? repoint.references : installed.references)
            }
        }

        /// Shared protections take the plan's references; new ones are
        /// appended as `applied`, as the apply journaled them.
        mutating func adopt(shared: [RouteSlicePlan.CrossLeasePlan.PlannedProtection],
                            new: [RouteSlicePlan.CrossLeasePlan.PlannedProtection]) {
            for planned in shared {
                if let index = view.protections.firstIndex(where: { $0.record == planned.record }) {
                    view.protections[index] = .init(holder: planned.holder, record: planned.record, references: planned.references)
                }
            }
            for planned in new {
                var record = planned.record
                record.phase = .applied
                view.protections.append(.init(holder: planned.holder, record: record, references: planned.references))
            }
        }

        /// Removes the lease, its tunnel routes, the protections it holds
        /// and its references. Records it held stay in the journal.
        mutating func drop(_ leaseID: LeaseID) {
            leases.removeAll { $0.leaseID == leaseID }
            connecting.removeAll { $0.leaseID == leaseID }
            view.tunnelRoutes.removeAll { $0.owner == leaseID }
            view.protections.removeAll { $0.holder == leaseID }
            for index in view.protections.indices {
                let installed = view.protections[index]
                view.protections[index] = .init(holder: installed.holder, record: installed.record,
                                                references: installed.references.filter { $0 != leaseID })
            }
        }

        /// A connected lease's route that is proven off its tunnel, for a
        /// range the attempt no longer routes.
        mutating func withhold(_ route: RouteRequest, of leaseID: LeaseID) {
            guard let index = leases.firstIndex(where: { $0.leaseID == leaseID }) else { return }
            leases[index].withheld.insert(route.prefix)
            leases[index].withdrawing.remove(route)
            view.tunnelRoutes.removeAll { $0.owner == leaseID && $0.route == route }
        }

        mutating func setWithdrawing(_ route: RouteRequest, _ open: Bool, of leaseID: LeaseID) {
            guard let index = leases.firstIndex(where: { $0.leaseID == leaseID }) else { return }
            if open { leases[index].withdrawing.insert(route) } else { leases[index].withdrawing.remove(route) }
        }

        mutating func setLooked(sighted: [RouteRequest: Set<LocalNetwork>], vacated: Set<IPPrefix>, of leaseID: LeaseID) {
            guard let index = leases.firstIndex(where: { $0.leaseID == leaseID }) else { return }
            leases[index].sighted = sighted
            leases[index].vacated = vacated
        }

        mutating func setWithheld(_ prefixes: Set<IPPrefix>, _ held: Bool, of leaseID: LeaseID) {
            guard let index = leases.firstIndex(where: { $0.leaseID == leaseID }) else { return }
            if held { leases[index].withheld.formUnion(prefixes) } else { leases[index].withheld.subtract(prefixes) }
        }

        /// Records an admitted route-slice lease as connecting.
        mutating func admit(_ admitted: Connecting) {
            drop(admitted.leaseID)
            connecting.append(admitted)
        }

        /// Adds a lease to an installed protection's references.
        mutating func reference(_ record: LeaseJournalSnapshot.ProtectionRoute, by leaseID: LeaseID) {
            guard let index = view.protections.firstIndex(where: { $0.record == record }) else { return }
            let installed = view.protections[index]
            guard !installed.references.contains(leaseID) else { return }
            view.protections[index] = .init(holder: installed.holder, record: installed.record, references: installed.references + [leaseID])
        }

        /// Test seam: a connected lease with nothing installed yet.
        mutating func register(leaseID: LeaseID, attemptID: AttemptID, tunnelIndex: UInt32, metadata: EngineNetworkMetadata,
                               leftOutRoutes: [IPPrefix] = [], addedRoutes: [IPPrefix] = []) {
            drop(leaseID)
            leases.append(.init(leaseID: leaseID, attemptID: attemptID, tunnelIndex: tunnelIndex, metadata: metadata,
                                leftOutRoutes: leftOutRoutes, addedRoutes: addedRoutes, order: nextOrder))
            nextOrder += 1
        }
    }

    /// The one switch for live re-pointing: whether connect applies and
    /// releases execute a `Repoint.executable` re-point (same kind, unscoped
    /// IPv4, address next hop) with a kernel route change. On in production
    /// helpers since the lane readback passed (2026-12-01), through
    /// `EngineEnvironment.networkRepointsEnabled`. A re-point that is not
    /// executable, or any re-point while this is off, is never issued: a
    /// connect skips or refuses as `RouteSlicePlan.crossLeasePlan`
    /// describes, and a release keeps the stale record with its holder
    /// pending. Recovery of an existing `changing` record is not affected.
    let repointsEnabled: Bool

    init(repointsEnabled: Bool = false) { self.repointsEnabled = repointsEnabled }

    private let condition = MonotonicCondition()
    private var busy = false
    private var waiters = 0
    private var table = Table()

    /// Runs one transaction inside the section. Waiting for the section
    /// counts against `deadline`: nil when it passed before the transaction
    /// could start (nothing ran). Without a deadline it waits until the
    /// section is free; every holder is bounded by its own deadline and the
    /// route calls' timeouts.
    func withSection<T>(until deadline: ContinuousClock.Instant? = nil,
                        now: () -> ContinuousClock.Instant = { ContinuousClock.now },
                        _ body: (inout Table) -> T) -> T? {
        condition.lock()
        waiters += 1
        while busy {
            if let deadline {
                let remaining = now().duration(to: deadline)
                guard remaining > .zero else {
                    waiters -= 1
                    condition.unlock()
                    return nil
                }
                // Relative, monotonic slices: a wall-clock change never
                // stretches the wait, and an injected clock is re-read promptly.
                condition.wait(for: min(remaining, .milliseconds(50)))
            } else {
                condition.wait()
            }
        }
        waiters -= 1
        if let deadline, now() >= deadline {
            condition.unlock()
            return nil
        }
        busy = true
        var current = table
        condition.unlock()
        let result = body(&current)
        condition.lock()
        table = current
        busy = false
        let leave = onLeave
        onLeave = nil
        condition.broadcast()
        condition.unlock()
        leave?()
        return result
    }

    /// Test seam: runs once, right after the current (or else the next)
    /// transaction releases the section and before its `withSection`
    /// returns, so a test can enter again exactly then.
    private var onLeave: (@Sendable () -> Void)?
    func runOnceAfterNextTransaction(_ hook: @escaping @Sendable () -> Void) { condition.withLock { onLeave = hook } }

    /// Threads waiting to enter. Exists for tests.
    var waitingCount: Int { condition.withLock { waiters } }

    /// A copy of the table between transactions. Exists for tests.
    var snapshot: Table { withSection { $0 }! }
}

// MARK: Release

extension NetworkOwnership {
    /// What the release step needs besides the table.
    struct ReleaseFacts {
        let ledger: any EngineLeaseLedger
        let routes: any RouteTable
        let snapshot: any NetworkSnapshotReader
        /// Set from `NetworkOwnership.repointsEnabled` by `release`.
        var repointsEnabled = false
        /// Set by `release`: receives each remaining lease's takeover report.
        var refresh: ((TakeoverReport) -> Void)? = nil
        /// How long after the first removal another one is still tried when
        /// one did not finish (`removeProtections`).
        var removalTime = Duration.seconds(4)
    }

    /// What one remaining connected lease's takeover did, for its status
    /// report. Delivered inside the release's transaction.
    struct TakeoverReport: Equatable, Sendable {
        let leaseID: LeaseID
        /// The re-plan the takeover applied (or attempted); nil when it was
        /// deferred or refused before any write.
        let plan: RouteSlicePlan.Plan?
        /// Tunnel routes added and read back on the lease's tunnel.
        let added: [RouteRequest]
        /// Planned additions refused with `EEXIST`: never adopted.
        let foreign: [RouteRequest]
        /// New protections installed and verified for this takeover.
        let protections: Int
        /// The takeover failed (an unresolved write), was refused, or was
        /// deferred: the prefixes it would have taken stay unrouted.
        let failed: Bool
        /// The routes were added, but a range the lease's user leaves out is
        /// on its tunnel, or that could not be ruled out: its attempt ends.
        var leftOut: RouteSliceApplier.Failure? = nil

        static func notRun(_ leaseID: LeaseID) -> Self { .init(leaseID: leaseID, plan: nil, added: [], foreign: [], protections: 0, failed: true) }
    }

    /// What happened to one remaining lease's takeover.
    enum TakeoverResult: Equatable, Sendable {
        /// The release left records pending: nothing was planned or written.
        case deferred(LeaseID)
        case unchanged(LeaseID)
        case refused(LeaseID)
        /// Additions installed; `replanned` when the verified table differed
        /// from the one the release plan assumed.
        case added(LeaseID, [RouteRequest], replanned: Bool)
        /// A write failed or did not read back: what was verified is owned,
        /// the rest is left as written, and the release stops with cleanup
        /// pending. The lease stays up.
        case failed(LeaseID, replanned: Bool)
    }

    /// One engine attempt, as the ledger names it.
    struct Attempt: Hashable, Sendable {
        let leaseID: LeaseID
        let attemptID: AttemptID
    }

    struct ReleaseOutcome: Equatable, Sendable {
        /// Every record the releasing engine held is gone or transferred,
        /// so its engine record may be cleared.
        let clean: Bool
        let takeovers: [TakeoverResult]
        /// Other attempts left with an unresolved write (a protection record
        /// whose install or deletion did not verify, or a tunnel addition
        /// that failed or did not read back): each stays cleanup pending.
        var pending: [Attempt] = []
    }

    /// The guarded install of one protection under its holder's record:
    /// journal `intent`, add, verify a fresh match, journal `applied`. Any
    /// failure stops with the record as last committed (an `intent` record
    /// stays for the guarded cleanup).
    static func install(_ planned: LeaseJournalSnapshot.ProtectionRoute, holder: Attempt, ledger: any EngineLeaseLedger,
                        routes: any RouteTable) -> Bool {
        guard let request = planned.request else { return false }
        var committed = ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        var record = planned
        record.phase = .intent
        guard ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: committed + [record]) else {
            return false
        }
        committed.append(record)
        guard (try? routes.add(request)) != nil,
              let rows = try? routes.routes(of: request.prefix.address.family),
              ProtectionRouteMatcher.observe(request, in: rows) == .matching else { return false }
        committed[committed.count - 1].phase = .applied
        return ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: committed)
    }

    /// Why a re-point stopped. Before `changing` is journaled (`kindChange`,
    /// `outsideVerifiedScope`, `notHeld`, `unreadable`, `notMatching`, a first
    /// `stopped` or `journalWrite`) nothing was written; after it, the record stays
    /// `changing` until the guarded cleanup resolves it.
    enum RepointFailure: Error, Equatable, Sendable {
        /// The gateway kind would change: never re-pointed.
        case kindChange
        /// Outside `Repoint.inVerifiedScope` (IPv6, on-link or scoped): never
        /// re-pointed.
        case outsideVerifiedScope
        /// The holder's journal no longer holds `current` exactly.
        case notHeld
        case unreadable
        /// The kernel row at the key is not exactly `current`.
        case notMatching
        /// After `changing` was journaled, and before any change, the row at
        /// the key was no longer exactly `current`: no change was issued.
        case replacedBeforeChange
        case stopped
        case journalWrite
        case routeWrite(RouteTableError)
        /// The fresh dump after the change does not show exactly the target.
        case notVerified
    }

    /// Re-points one installed protection in place under its holder's
    /// record: verify the row still matches `current`; journal `changing`
    /// (target and previous identities); verify again, from a fresh dump,
    /// that exactly `current` stands (a row replaced during the journal
    /// write is never changed); a kernel route change to the target; a fresh
    /// dump must show exactly the target (next hop, interface and the
    /// helper's flags); journal the target as `applied`. Nil when every step
    /// succeeded. `proceed` (stop, deadline, attempt identity) is checked
    /// before each journal and route write. On any failure the record is
    /// left as last committed; the caller marks the holder cleanup pending
    /// and makes no further change in its transaction.
    ///
    /// A `changing` record left behind is resolved only by the guarded
    /// cleanup, behind the release barrier: every tunnel route that may
    /// cover it must be gone first. Until then the table keeps naming the
    /// last verified record while the journal holds `changing`, so every
    /// later plan refuses and the holder stays pending. Releasing the holder
    /// alone is not always enough: while other leases stay connected, or
    /// another journaled engine is not proven quiesced, the record is kept,
    /// and it clears only once they are gone too (or on a restart that
    /// proves every interface absent).
    static func repoint(_ repoint: RouteSlicePlan.CrossLeasePlan.Repoint, holder: Attempt, ledger: any EngineLeaseLedger,
                        routes: any RouteTable, proceed: () -> Bool = { true }) -> RepointFailure? {
        guard !repoint.changesKind else { return .kindChange }
        guard repoint.inVerifiedScope else { return .outsideVerifiedScope }
        let current = repoint.current
        guard current.phase == .applied, let previousRequest = current.request, let targetRequest = repoint.target.request,
              previousRequest.prefix == targetRequest.prefix else { return .notHeld }
        var committed = ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
        guard let index = committed.firstIndex(of: current) else { return .notHeld }
        let family = targetRequest.prefix.address.family
        guard let before = try? routes.routes(of: family) else { return .unreadable }
        guard ProtectionRouteMatcher.observe(previousRequest, in: before) == .matching else { return .notMatching }
        guard proceed() else { return .stopped }
        committed[index] = repoint.target.changing(from: current)
        guard ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: committed) else {
            return .journalWrite
        }
        guard let fresh = try? routes.routes(of: family),
              ProtectionRouteMatcher.observe(previousRequest, in: fresh) == .matching else { return .replacedBeforeChange }
        guard proceed() else { return .stopped }
        do { try routes.change(targetRequest) } catch { return .routeWrite(error as? RouteTableError ?? .malformed) }
        guard let after = try? routes.routes(of: family), ProtectionRouteMatcher.observe(targetRequest, in: after) == .matching else {
            return .notVerified
        }
        guard proceed() else { return .stopped }
        committed[index] = repoint.applied
        guard ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: committed) else {
            return .journalWrite
        }
        return nil
    }

    /// The recovery barrier's evidence, supplied by the supervisor.
    struct Evidence {
        /// Journaled attempts proven quiesced in this helper (reaped, UID
        /// swept, interface absent), as recovery phase 1 requires.
        let quiesced: () -> Set<Attempt>
        /// Whether a unit's interface is absent now; may poll, so it is only
        /// called outside the section.
        let interfaceAbsent: (Int) -> Bool
    }

    /// Releases one engine in one section transaction. Cleanup is marked
    /// pending inside that transaction, before the section is left: for the
    /// releasing attempt when not clean, and for every other attempt left
    /// with an unresolved write, so no later transaction can see the state
    /// without the marks.
    ///
    /// The recovery barrier (with `evidence`): when the
    /// release may write any protection (the releasing attempt holds one, or
    /// another lease, connected or connecting, is in the table, so the plan may delete, transfer or
    /// install records others hold), every other journaled attempt must be
    /// in the table with a matching attempt (the planner accounts for it) or
    /// proven quiesced with its interface absent, polled before entering.
    /// Inside the section the journaled attempts, the table's exemptions and
    /// the quiesced set are checked again before any change; anything that
    /// no longer holds keeps every record, cleanup pending.
    ///
    /// `reported`, when given, runs inside the transaction once it is done
    /// (also when the release was refused or stopped early), with every
    /// remaining connected lease's takeover report: the caller refreshes
    /// status reports there, so no later transaction can publish an older one.
    func release(leaseID: LeaseID, attemptID: AttemptID, facts: ReleaseFacts, evidence: Evidence? = nil,
                 reported: (([TakeoverReport]) -> Void)? = nil) -> ReleaseOutcome {
        var facts = facts
        facts.repointsEnabled = repointsEnabled
        let collected = TakeoverReports()
        facts.refresh = { collected.append($0) }
        let ledger = facts.ledger
        let refused = ReleaseOutcome(clean: false, takeovers: [])
        func mayWrite(_ table: Table) -> Bool {
            !ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID).isEmpty || table.live.contains { $0.leaseID != leaseID }
        }
        func planned(_ table: Table) -> Set<Attempt> { table.attempts }
        func others() -> [Attempt] {
            ledger.journaledEngines().filter { $0.leaseID != leaseID }.map { .init(leaseID: $0.leaseID, attemptID: $0.attemptID) }
        }
        var proven: Set<Attempt> = []
        var polled = false
        if let evidence {
            let before = snapshot
            if mayWrite(before) {
                polled = true
                let exempt = planned(before), quiesced = evidence.quiesced()
                for other in ledger.journaledEngines() where other.leaseID != leaseID {
                    let attempt = Attempt(leaseID: other.leaseID, attemptID: other.attemptID)
                    if exempt.contains(attempt) { continue }
                    guard quiesced.contains(attempt), evidence.interfaceAbsent(other.interfaceUnit) else {
                        ledger.markCleanupPending(leaseID: leaseID, attemptID: attemptID)
                        if let reported { _ = withSection { _ in reported([]) } }
                        return refused
                    }
                    proven.insert(attempt)
                }
            }
        }
        return withSection { table in
            if let evidence, mayWrite(table) {
                let exempt = planned(table), quiesced = evidence.quiesced()
                let holds = polled && others().allSatisfy { exempt.contains($0) || (proven.contains($0) && quiesced.contains($0)) }
                guard holds else {
                    ledger.markCleanupPending(leaseID: leaseID, attemptID: attemptID)
                    reported?([])
                    return refused
                }
            }
            let outcome = table.release(leaseID: leaseID, attemptID: attemptID, facts: facts)
            if !outcome.clean { ledger.markCleanupPending(leaseID: leaseID, attemptID: attemptID) }
            for affected in outcome.pending { ledger.markCleanupPending(leaseID: affected.leaseID, attemptID: affected.attemptID) }
            reported?(collected.all)
            return outcome
        }!
    }
}

extension NetworkOwnership {
    /// What a takeover's kernel recheck found.
    enum TakeoverCheck: Equatable, Sendable {
        case holds
        /// Something the takeover would build on moved; nothing is written.
        case refuse
        /// A shared protection no longer matches while installed tunnel
        /// routes of these leases (whose rows stand) still cover its
        /// destination: live coverage drifted. Refused, each covering
        /// attempt is kept cleanup pending, and the release stops there (not
        /// clean, every later takeover deferred).
        case drift([LeaseID])
    }

    /// The takeover recheck, pure, against a fresh dump. Refused when an
    /// installed tunnel route of the receiving lease no longer stands, a
    /// shared protection (or one in `protections`, just installed) no
    /// longer matches (drift when an installed route
    /// still covers it, a refusal when only the proposed additions would),
    /// or a reused foreign host route is no longer the usable route the
    /// planner selects: exactly one unscoped row at its key in the full
    /// dump, and the best unscoped match outside helper tunnels and
    /// rows matching a journaled protection must be exactly that host row
    /// and pass the
    /// planner's forwarding and next-hop checks (no reject, blackhole or
    /// down row, no unusable next hop).
    static func takeoverCheck(_ plan: RouteSlicePlan.Plan, installed: Set<RouteRequest>,
                              protections extra: [LeaseJournalSnapshot.ProtectionRoute] = [],
                              tunnelRoutes: [RouteSlicePlan.OwnedTunnelRoute], rows: [KernelRoute],
                              helperTunnels: Set<UInt32>, journaled: [RouteRequest]) -> TakeoverCheck {
        for route in installed where ProtectionRouteMatcher.observeTunnelRoute(route, in: rows) != .matching { return .refuse }
        var drifted: [LeaseID] = []
        var refused = false
        for record in (plan.crossLease?.sharedProtections ?? []).map(\.record) + extra {
            guard let request = record.request else { return .refuse }
            guard ProtectionRouteMatcher.observe(request, in: rows) != .matching else { continue }
            let target = request.prefix.address
            let covering = tunnelRoutes.filter {
                RoutePrefixArithmetic.contains($0.route.prefix, address: target)
                    && ProtectionRouteMatcher.observeTunnelRoute($0.route, in: rows) == .matching
            }
            if covering.isEmpty { refused = true }
            for owner in covering.map(\.owner) where !drifted.contains(owner) { drifted.append(owner) }
        }
        if !drifted.isEmpty { return .drift(drifted) }
        if refused { return .refuse }
        guard !plan.reusedHostRoutes.isEmpty else { return .holds }
        let underlying = KernelRouteSnapshot.routes(rows.filter {
            row in !row.isScoped && !helperTunnels.contains(row.interfaceIndex)
                && !journaled.contains { ProtectionRouteMatcher.observe($0, in: [row]) == .matching }
        })
        guard var budget = try? ProtectedRouteModel.OperationBudget(limit: RouteSlicePlan.operationLimit) else { return .refuse }
        for address in plan.reusedHostRoutes {
            // The full dump first: exactly one unscoped row at the key,
            // whoever wrote it (a helper-tunnel or helper row competes too).
            let atKey = rows.filter { $0.prefix.length == address.bitWidth && $0.prefix.address == address && !$0.isScoped }
            guard atKey.count == 1 else { return .refuse }
            guard let selected = try? ProtectedRouteModel.lookup(address, routes: underlying, budget: &budget),
                  selected.prefix.length == address.bitWidth, selected.prefix.address == address else { return .refuse }
        }
        return .holds
    }
}

/// Collects one release's takeover reports; used only inside its section.
private final class TakeoverReports {
    private(set) var all: [NetworkOwnership.TakeoverReport] = []
    func append(_ report: NetworkOwnership.TakeoverReport) { all.append(report) }
}

extension NetworkOwnership.Table {
    typealias Route = LeaseJournalSnapshot.ProtectionRoute

    /// Releases one engine after its runner is reaped, its UID swept and its
    /// interface proven absent (its tunnel routes went with the interface).
    /// Ownership is dropped first. Alone in the table, every record it
    /// holds goes through the guarded cleanup, each by itself as the
    /// deletions below are. Beside other leases, the release plan is
    /// executed in order: transfers, deletions, re-points (`Repoint.executable`
    /// only, and only with no record pending), installs, then takeovers in
    /// connection order. The first failed or unverified journal or kernel
    /// step, a takeover's included, stops the release with cleanup pending
    /// and no further change, except that every deletion is tried; a failed
    /// takeover never ends a lease.
    mutating func release(leaseID: LeaseID, attemptID: AttemptID, facts: NetworkOwnership.ReleaseFacts) -> NetworkOwnership.ReleaseOutcome {
        // A release for another attempt than the one the table holds is
        // stale: it changes nothing here.
        if let held = attempt(of: leaseID), held != attemptID { return .init(clean: false, takeovers: []) }
        let ledger = facts.ledger
        pruneRemoved(facts: facts, leaving: .init(leaseID: leaseID, attemptID: attemptID))
        let records = ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID)
        // The releasing lease, connected or still connecting.
        let connected = lease(leaseID)
        let admitted = connecting.first { $0.leaseID == leaseID }
        let others = leases.filter { $0.leaseID != leaseID }
        let live = self.live
        let otherTunnels = tunnelIndices.subtracting([connected?.tunnelIndex, admitted?.tunnelIndex].compactMap { $0 })
        let before = view
        let tracked = Set(before.protections.filter { $0.holder == leaseID }.map(\.record.key))
        drop(leaseID)
        guard live.contains(where: { $0.leaseID != leaseID }) else {
            guard !records.isEmpty else { return .init(clean: true, takeovers: []) }
            let left = NetworkOwnership.removeProtections(Set(records.map(\.key)), holder: .init(leaseID: leaseID, attemptID: attemptID),
                                                          facts: facts, limit: .now.advanced(by: facts.removalTime))
            return .init(clean: left.isEmpty, takeovers: [])
        }
        // Beside other leases, a record the table does not track (an apply
        // that failed before its commit, or an engine known only from the
        // journal) may cover what they need: keep it, fail closed. One whose
        // route is gone covers nothing. The view has none of them: `drop`.
        guard connected != nil || admitted != nil, records.allSatisfy({ tracked.contains($0.key) }) else {
            let kept = NetworkOwnership.pruneRemoved(holder: .init(leaseID: leaseID, attemptID: attemptID), facts: facts, left: true)
            return .init(clean: kept.isEmpty, takeovers: [])
        }
        let routes = facts.routes
        let kernel: [KernelRoute]? = {
            guard let v4 = try? routes.routes(of: .ipv4), let v6 = try? routes.routes(of: .ipv6) else { return nil }
            return v4 + v6
        }()
        // A connecting lease added no tunnel route; an unknown index names
        // no row (0 is never a tunnel's).
        let input = RouteReleasePlan.Input(
            releasing: leaseID, releasedTunnelIndex: connected?.tunnelIndex ?? admitted?.tunnelIndex ?? 0, leases: live, ownership: before,
            remaining: others.map {
                .init(leaseID: $0.leaseID, metadata: $0.metadata, leftOutRoutes: $0.leftOutRoutes, addedRoutes: $0.addedRoutes,
                      withheld: $0.withheld, tunnelIndex: $0.tunnelIndex)
            },
            helperTunnelInterfaces: otherTunnels, helperTunnelHosts: others.flatMap(\.hosts),
            localNetworks: facts.snapshot.localNetworks(), systemResolvers: facts.snapshot.systemResolvers(),
            kernelRoutes: kernel, journaledProtections: ledger.allProtectionRoutes(), executesRepoints: facts.repointsEnabled)
        guard let plan = try? RouteReleasePlan.make(input) else { return .init(clean: false, takeovers: []) }
        return execute(plan, releasing: .init(leaseID: leaseID, attemptID: attemptID), facts: facts)
    }

    private mutating func execute(_ plan: RouteReleasePlan.Plan, releasing: NetworkOwnership.Attempt,
                                  facts: NetworkOwnership.ReleaseFacts) -> NetworkOwnership.ReleaseOutcome {
        let ledger = facts.ledger
        let stopped = NetworkOwnership.ReleaseOutcome(clean: false, takeovers: [])
        func stoppedAffecting(_ holder: LeaseID) -> NetworkOwnership.ReleaseOutcome {
            guard holder != releasing.leaseID, let attempt = attempt(of: holder) else { return stopped }
            return .init(clean: false, takeovers: [], pending: [.init(leaseID: holder, attemptID: attempt)])
        }
        // The table follows each verified step, so a stop leaves it naming
        // exactly the records the journal holds for live leases.
        func references(_ record: Route) -> [LeaseID] { plan.retained.first { $0.record == record }?.references ?? [] }
        // 1. Transfers, one journal write each.
        for transfer in plan.transfers {
            guard let target = attempt(of: transfer.to), transfer.from == releasing.leaseID,
                  ledger.transferProtectionRoute(key: transfer.record.key, from: releasing.leaseID, attempt: releasing.attemptID,
                                                 to: transfer.to, attempt: target) else { return stopped }
            view.protections.append(.init(holder: transfer.to, record: transfer.record, references: references(transfer.record)))
        }
        // 2. Deletions, per holder, through the guarded cleanup. They do not
        // depend on each other, so one that does not finish stops only what
        // comes after all of them.
        var holders: [LeaseID] = []
        for deletion in plan.deletions where !holders.contains(deletion.holder) { holders.append(deletion.holder) }
        var isDeleted = true
        var unresolved: [NetworkOwnership.Attempt] = []
        let limit = ContinuousClock.now.advanced(by: facts.removalTime)
        for holder in holders where isDeleted || ContinuousClock.now < limit {
            let attempt = holder == releasing.leaseID ? releasing.attemptID : attempt(of: holder)
            guard let attempt else { isDeleted = false; continue }
            let keys = Set(plan.deletions.filter { $0.holder == holder }.map(\.record.key))
            let all = ledger.protectionRoutes(leaseID: holder, attemptID: attempt)
            guard keys.isSubset(of: Set(all.map(\.key))) else { isDeleted = false; continue }
            let left = NetworkOwnership.removeProtections(keys, holder: .init(leaseID: holder, attemptID: attempt), facts: facts, limit: limit)
            view.protections.removeAll { $0.holder == holder && keys.contains($0.record.key) && !left.contains($0.record) }
            guard !left.isEmpty else { continue }
            isDeleted = false
            if holder != releasing.leaseID { unresolved.append(.init(leaseID: holder, attemptID: attempt)) }
        }
        guard isDeleted else { return .init(clean: false, takeovers: [], pending: unresolved) }
        // 3. Re-points of retained records, each verified before the table
        // names the target. Not while a record stays pending (as takeovers
        // are deferred then), and never one that is not `Repoint.executable`
        // (a gateway kind change, IPv6, on-link): that record is left as it is.
        // One not executed (re-pointing disabled, or not executable) keeps
        // its stale next hop, fail closed: its holder stays cleanup pending.
        var repointed: [RouteSlicePlan.CrossLeasePlan.Repoint] = []
        var stale: [NetworkOwnership.Attempt] = []
        for repoint in plan.cleanupPending ? [] : plan.repoints where !facts.repointsEnabled || !repoint.executable {
            guard let attempt = attempt(of: repoint.holder), repoint.holder != releasing.leaseID else { return stopped }
            let holder = NetworkOwnership.Attempt(leaseID: repoint.holder, attemptID: attempt)
            if !stale.contains(holder) { stale.append(holder) }
        }
        for repoint in plan.cleanupPending ? [] : plan.repoints where facts.repointsEnabled && repoint.executable {
            guard let attempt = attempt(of: repoint.holder), repoint.holder != releasing.leaseID else { return stopped }
            if NetworkOwnership.repoint(repoint, holder: .init(leaseID: repoint.holder, attemptID: attempt),
                                        ledger: ledger, routes: facts.routes) != nil {
                adopt(repointed: repointed, planned: false)
                return stoppedAffecting(repoint.holder)
            }
            repointed.append(repoint)
        }
        func settled(_ record: Route) -> Route { repointed.first { $0.current == record }?.applied ?? record }
        // 4. Installs, each verified before the plan's view is adopted.
        var installed: [RouteSlicePlan.CrossLeasePlan.PlannedProtection] = []
        for planned in plan.installs {
            guard install(planned, facts: facts) else {
                adopt(repointed: repointed, planned: false)
                adopt(shared: [], new: installed)
                return stoppedAffecting(planned.holder)
            }
            installed.append(planned)
        }
        view = RouteSlicePlan.OwnershipView(
            tunnelRoutes: view.tunnelRoutes,
            protections: plan.retained.map { .init(holder: $0.holder, record: settled($0.record), references: $0.references) })
        adopt(shared: [], new: plan.installs)
        // 5. Takeovers in connection order, each from verified state.
        var results: [NetworkOwnership.TakeoverResult] = []
        for (position, takeover) in plan.takeovers.enumerated() {
            guard let lease = lease(takeover.leaseID) else { results.append(.refused(takeover.leaseID)); continue }
            if case .deferred = takeover.outcome {
                results.append(.deferred(lease.leaseID))
                facts.refresh?(.notRun(lease.leaseID))
                continue
            }
            // The plan assumed every earlier step applied as planned; when
            // the verified table differs, whatever the planned outcome, the
            // lease is planned again from what is verified.
            let applied: Applied
            if view != takeover.assumes {
                guard let fresh = replan(lease, facts: facts) else {
                    results.append(.refused(lease.leaseID))
                    facts.refresh?(.notRun(lease.leaseID))
                    continue
                }
                applied = apply(fresh, for: lease, replanned: true, facts: facts)
            } else {
                switch takeover.outcome {
                case .deferred, .refused:
                    applied = (.refused(lease.leaseID), nil, .notRun(lease.leaseID))
                case .unchanged(let current):
                    applied = (.unchanged(lease.leaseID), nil,
                               .init(leaseID: lease.leaseID, plan: current, added: [], foreign: [], protections: 0, failed: false))
                case .added(let planned):
                    applied = apply(planned.plan, for: lease, replanned: false, facts: facts)
                }
            }
            results.append(applied.result)
            facts.refresh?(applied.report)
            // An unresolved write (a record left `intent`, a tunnel add that
            // failed or did not read back) or confirmed live drift stops
            // every further change until a reconciliation verifies the
            // state: cleanup stays pending, and every later lease's takeover
            // is deferred (its report shows it did not run).
            if let affected = applied.unresolved {
                for later in plan.takeovers.dropFirst(position + 1) where self.lease(later.leaseID) != nil {
                    facts.refresh?(.notRun(later.leaseID))
                }
                let unresolved = affected.leaseID == releasing.leaseID || stale.contains(affected) ? [] : [affected]
                return .init(clean: false, takeovers: results, pending: stale + unresolved)
            }
        }
        return .init(clean: !plan.cleanupPending, takeovers: results, pending: stale)
    }

    /// A fresh dump checked against every kernel fact a takeover builds on
    /// (`NetworkOwnership.takeoverCheck`).
    private func prerequisites(_ plan: RouteSlicePlan.Plan, for lease: NetworkOwnership.Lease, installed: Set<RouteRequest>,
                               also protections: [LeaseJournalSnapshot.ProtectionRoute] = [],
                               facts: NetworkOwnership.ReleaseFacts) -> NetworkOwnership.TakeoverCheck {
        guard facts.ledger.journaledAttempt(leaseID: lease.leaseID) == lease.attemptID,
              let v4 = try? facts.routes.routes(of: .ipv4), let v6 = try? facts.routes.routes(of: .ipv6) else { return .refuse }
        return NetworkOwnership.takeoverCheck(plan, installed: installed, protections: protections, tunnelRoutes: view.tunnelRoutes, rows: v4 + v6,
                                              helperTunnels: tunnelIndices,
                                              journaled: facts.ledger.allProtectionRoutes().compactMap(\.request))
    }

    /// Keeps each attempt of `leases` cleanup pending, inside the section.
    private func markPending(_ leases: [LeaseID], facts: NetworkOwnership.ReleaseFacts) {
        for owner in leases {
            if let attempt = attempt(of: owner) { facts.ledger.markCleanupPending(leaseID: owner, attemptID: attempt) }
        }
    }

    private func install(_ planned: RouteSlicePlan.CrossLeasePlan.PlannedProtection, facts: NetworkOwnership.ReleaseFacts) -> Bool {
        guard let attempt = attempt(of: planned.holder) else { return false }
        return NetworkOwnership.install(planned.record, holder: .init(leaseID: planned.holder, attemptID: attempt),
                                        ledger: facts.ledger, routes: facts.routes)
    }

    /// The lease's takeover re-planned against the verified table and a
    /// fresh dump. Nil when it cannot be planned.
    private func replan(_ lease: NetworkOwnership.Lease, facts: NetworkOwnership.ReleaseFacts) -> RouteSlicePlan.Plan? {
        guard let v4 = try? facts.routes.routes(of: .ipv4), let v6 = try? facts.routes.routes(of: .ipv6) else { return nil }
        let input = RouteSlicePlan.Input(
            leaseID: lease.leaseID, metadata: lease.metadata, leftOutRoutes: lease.leftOutRoutes, addedRoutes: lease.addedRoutes,
            withheld: lease.withheld, tunnelIndex: lease.tunnelIndex,
            helperTunnelInterfaces: tunnelIndices, helperTunnelHosts: leases.flatMap(\.hosts),
            localNetworks: facts.snapshot.localNetworks(), systemResolvers: facts.snapshot.systemResolvers(),
            kernelRoutes: v4 + v6, journaledProtections: facts.ledger.allProtectionRoutes(),
            crossLease: .init(leases: live, ownership: view, repointsEnabled: facts.repointsEnabled))
        return try? RouteSlicePlan.make(input, helperRouteLimit: .skip)
    }

    /// One lease planned from what is verified now, and that plan applied.
    mutating func replanAndApply(_ lease: NetworkOwnership.Lease, facts: NetworkOwnership.ReleaseFacts) -> Applied? {
        guard let plan = replan(lease, facts: facts) else { return nil }
        return apply(plan, for: lease, replanned: true, facts: facts)
    }

    /// A takeover's outcome, the attempt it left unresolved (if any) and its
    /// status report.
    typealias Applied = (result: NetworkOwnership.TakeoverResult, unresolved: NetworkOwnership.Attempt?,
                         report: NetworkOwnership.TakeoverReport)

    /// Executes one add-only takeover, once its kernel prerequisites hold
    /// (`NetworkOwnership.takeoverCheck`): new protections first, then tunnel
    /// routes (`EEXIST` is a foreign key, never adopted), each addition read
    /// back on the lease's tunnel before the table names it as owned. A
    /// re-plan that would drop an installed route, or that needs a re-point
    /// (the release's own re-points run before any takeover, and a takeover
    /// never re-points), is refused with nothing written. `unresolved` names
    /// the attempt left with a failed or unverified write (the protection's
    /// holder, or the lease for a tunnel addition): what was verified is
    /// published, the rest is left as written, and the caller stops.
    private mutating func apply(_ plan: RouteSlicePlan.Plan, for lease: NetworkOwnership.Lease, replanned: Bool, narrowed: Bool = false,
                                facts: NetworkOwnership.ReleaseFacts) -> Applied {
        let owned = view.tunnelRoutes.filter { $0.owner == lease.leaseID }
        let installed = Set(owned.map(\.route))
        let cross = plan.crossLease
        guard Set(owned.filter { !$0.dnsServer }.map(\.route)).isSubset(of: Set(plan.tunnelRoutes)), cross?.repoints.isEmpty ?? true else {
            return (.refused(lease.leaseID), nil, .notRun(lease.leaseID))
        }
        // A plan leaves out the ranges local networks hold by itself.
        setWithheld(plan.localRanges, true, of: lease.leaseID)
        let additions = plan.tunnelRoutes.filter { !installed.contains($0) }
        if !additions.isEmpty {
            // Read again: a local network can have come since the plan. Its
            // ranges stay out, and so does a wider route that would capture
            // a range whose local network has no route of its own yet.
            guard let networks = facts.snapshot.attachedNetworks() else { return (.refused(lease.leaseID), nil, .notRun(lease.leaseID)) }
            let exposed = LocalNetworkCollision.exposed(withheld: lease.withheld, inside: Set(additions.map(\.prefix)),
                                                        localNetworks: networks, table: facts.routes)
            let blocked = additions.filter { route in
                networks.contains { facts.snapshot.yields($0.prefix) && $0.prefix.contains(route.prefix) } || exposed.contains(where: route.prefix.contains)
            }
            // Planned again without them, once: a protection that only they
            // need must not be written either.
            if !blocked.isEmpty {
                for route in blocked { withhold(route, of: lease.leaseID) }
                guard !narrowed, let current = self.lease(lease.leaseID), let fresh = replan(current, facts: facts)
                else { return (.refused(lease.leaseID), nil, .notRun(lease.leaseID)) }
                return apply(fresh, for: current, replanned: true, narrowed: true, facts: facts)
            }
        }
        let new = cross?.newProtections ?? []
        guard !additions.isEmpty || !new.isEmpty else {
            return (.unchanged(lease.leaseID), nil, .init(leaseID: lease.leaseID, plan: plan, added: [], foreign: [], protections: 0, failed: false))
        }
        // The table only mirrors what was verified; the kernel may have moved
        // since. As a connect does before its writes: the receiving attempt
        // is still its record's, its installed tunnel routes still stand,
        // every shared protection still matches and every reused foreign
        // host route is still the one host row. Otherwise nothing is written.
        switch prerequisites(plan, for: lease, installed: installed, facts: facts) {
        case .holds:
            break
        case .refuse:
            return (.refused(lease.leaseID), nil, .notRun(lease.leaseID))
        case .drift(let covering):
            // Live routes still cover a protection that no longer matches:
            // each covering attempt stays cleanup pending (marked inside the
            // section), so no new admission proceeds; nobody is ended. It
            // blocks: the release stops here, not clean.
            markPending(covering, facts: facts)
            return (.refused(lease.leaseID), .init(leaseID: lease.leaseID, attemptID: lease.attemptID), .notRun(lease.leaseID))
        }
        var verified: [RouteSlicePlan.CrossLeasePlan.PlannedProtection] = []
        var added: [RouteRequest] = []
        var foreign: [RouteRequest] = []
        func report(failed: Bool) -> NetworkOwnership.TakeoverReport {
            .init(leaseID: lease.leaseID, plan: plan, added: added, foreign: foreign, protections: verified.count, failed: failed)
        }
        func unresolved(_ owner: LeaseID) -> Applied {
            view.tunnelRoutes += added.map { .init(owner: lease.leaseID, route: $0) }
            adopt(shared: [], new: verified)
            let affected: NetworkOwnership.Attempt = attempt(of: owner).map { .init(leaseID: owner, attemptID: $0) }
                ?? .init(leaseID: lease.leaseID, attemptID: lease.attemptID)
            return (.failed(lease.leaseID, replanned: replanned), affected, report(failed: true))
        }
        for protection in new {
            guard install(protection, facts: facts) else { return unresolved(protection.holder) }
            verified.append(protection)
        }
        // Again right before the tunnel additions: the installs above took
        // journal and kernel writes, during which a shared protection, one
        // just installed or a reused foreign host could have moved. The
        // verified installs stay owned; the takeover stops, unresolved.
        if !verified.isEmpty {
            switch prerequisites(plan, for: lease, installed: installed, also: verified.map(\.record), facts: facts) {
            case .holds: break
            case .refuse: return unresolved(lease.leaseID)
            case .drift(let covering):
                markPending(covering, facts: facts)
                return unresolved(lease.leaseID)
            }
        }
        let openRemovals = additions.isEmpty ? [] : facts.ledger.allProtectionRoutes().openRemovals
        for route in additions {
            guard !openRemovals.contains(route.prefix) else { foreign.append(route); continue }
            do {
                try facts.routes.add(route)
            } catch RouteTableError.exists {
                foreign.append(route)
                continue
            } catch {
                return unresolved(lease.leaseID)
            }
            guard let rows = try? facts.routes.routes(of: route.prefix.address.family),
                  ProtectionRouteMatcher.observeTunnelRoute(route, in: rows) == .matching else { return unresolved(lease.leaseID) }
            added.append(route)
        }
        view.tunnelRoutes += added.map { .init(owner: lease.leaseID, route: $0) }
        adopt(shared: cross?.sharedProtections ?? [], new: verified)
        // The proof belongs to this change, not to the next regular check.
        // Everything written is verified and owned, so nothing is unresolved:
        // the attempt's own teardown releases it.
        let leftOut = LeftOutRoutes(ranges: lease.leftOutRoutes, tunnelIndex: lease.tunnelIndex, hosts: lease.hosts)
        if let failure = leftOut.failure(table: facts.routes) {
            var failed = report(failed: true)
            failed.leftOut = failure
            return (.failed(lease.leaseID, replanned: replanned), nil, failed)
        }
        return (.added(lease.leaseID, added, replanned: replanned), nil, report(failed: false))
    }
}
