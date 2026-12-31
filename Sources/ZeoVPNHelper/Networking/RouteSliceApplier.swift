import Darwin
import Foundation
import PrivilegedIPC
import VPNCore

/// System facts the route plan needs besides the routing table. Nil is an
/// unknown read, distinct from a known empty one.
protocol NetworkSnapshotReader: Sendable {
    /// Every attached network. Plans ask `localNetworks` instead.
    func attachedSubnets() -> [IPPrefix]?
    /// Whether a local network may take a range from a VPN, at the connect
    /// and while connected.
    func yields(_ network: IPPrefix) -> Bool
    /// The same networks, each with the interface that has the address.
    func attachedNetworks() -> [LocalNetwork]?
    func systemResolvers() -> [IPAddressLiteral]?
}

extension NetworkSnapshotReader {
    func yields(_ network: IPPrefix) -> Bool { LocalNetworkCollision.isOrdinary(network) }

    /// The attached networks that may take a range. The others are left out
    /// here, so no plan and no DNS check can give way to them.
    func localNetworks() -> [IPPrefix]? { attachedSubnets()?.filter(yields) }
}

struct SystemNetworkSnapshotReader: NetworkSnapshotReader {
    func attachedSubnets() -> [IPPrefix]? { try? LocalNetworks.subnets(LocalNetworks.readRecords()) }
    func attachedNetworks() -> [LocalNetwork]? { try? LocalNetworks.attached(LocalNetworks.readRecords()) { if_nametoindex($0) } }
    func systemResolvers() -> [IPAddressLiteral]? { try? SystemResolvers.read() }
}

struct UnknownNetworkSnapshotReader: NetworkSnapshotReader {
    func attachedSubnets() -> [IPPrefix]? { nil }
    func attachedNetworks() -> [LocalNetwork]? { nil }
    func systemResolvers() -> [IPAddressLiteral]? { nil }
}

/// Route slice S4: applies one engine's route plan. M2 re-points first
/// (each through `NetworkOwnership.repoint`, under its holder's record),
/// then new protections, each journaled under its holder's record (this
/// attempt's, or another lease's by the holder rule) as `intent` before its
/// add and `applied` after a fresh dump shows it matching; then the tunnel
/// routes.
/// At every checkpoint (before each re-point and protection, before the
/// tunnel routes, and before the engine is reported up) it requires: the
/// deadline not passed and no stop requested; every shared protection's row
/// still matching (a re-pointed one at its target);
/// a fresh replan equal to the original (with a cross-lease context, except
/// that a planned key not yet added may now be held by a foreign row: that
/// route is skipped as foreign, as an add refused with EEXIST is); every
/// installed protection still
/// uniquely matching and every pending one still absent; and every reused
/// foreign host route unchanged. Any failure leaves cleanup to the engine's
/// teardown, which closes the interface (removing the tunnel routes) and runs
/// the guarded protection cleanup.
struct RouteSliceApplier {
    enum Failure: Error, Equatable, Sendable {
        case refused(RouteSlicePlan.Refusal)
        case changed
        case deadline
        case stopped
        case journalWrite
        case routeWrite(RouteTableError)
        case unreadable
        /// After connect (`RouteStanding`), never from an apply.
        case routesLost
        case routesUnverified
        /// A range the user leaves out is on the tunnel: seen before the
        /// attempt is published up, or by a later check.
        case leftOutRouted
    }

    /// The attempt's current routes: its connect apply, then each takeover.
    struct Report: Equatable, Sendable {
        /// The latest plan: the connect plan, or a takeover's re-plan.
        let plan: RouteSlicePlan.Plan
        /// Tunnel routes this attempt installed (a takeover only adds).
        let installed: [RouteRequest]
        /// Planned tunnel routes not added because a foreign route holds the
        /// key: refused with EEXIST, or found foreign at a checkpoint first.
        let foreignRoutes: [RouteRequest]
        /// Protection routes this attempt's writes installed, under any
        /// holder (the connect plan's, then each takeover's).
        let installedProtectionCount: Int
        /// Host routes for the attempt's DNS servers, added after the split
        /// routes (`DNSServerRoutes`). Never part of `plan`.
        var dnsServerRoutes: [RouteRequest] = []

        init(plan: RouteSlicePlan.Plan, installed: [RouteRequest], foreignRoutes: [RouteRequest], installedProtectionCount: Int? = nil) {
            self.plan = plan
            self.installed = installed
            self.foreignRoutes = foreignRoutes
            self.installedProtectionCount = installedProtectionCount ?? plan.protections.count
        }
    }

    typealias Route = LeaseJournalSnapshot.ProtectionRoute

    let leaseID: LeaseID
    let attemptID: AttemptID
    let table: any RouteTable
    let ledger: any EngineLeaseLedger
    /// Fresh inputs for each replan; nil members are unknown reads.
    let inputs: () -> RouteSlicePlan.Input
    /// A progress deadline, checked between operations; each blocking route
    /// call keeps its own bound.
    let deadline: ContinuousClock.Instant
    let now: () -> ContinuousClock.Instant
    let stopRequested: () -> Bool
    /// M2: the ownership table as the serial network section saw it when
    /// this transaction began. Every plan and re-plan carries it, with this
    /// attempt's installed tunnel routes as `inFlight`. Nil plans the lease
    /// alone.
    var crossLease: RouteSlicePlan.CrossLeaseContext? = nil
    /// Whether the attempt is still the one its engine record names; checked
    /// with the stop and the deadline before every journal and route write.
    var revalidate: () -> Bool = { true }
    /// The attempt of every other lease in the table, for re-pointing a
    /// record it holds. A holder missing here is refused before any write.
    var holderAttempts: [LeaseID: AttemptID] = [:]
    /// `NetworkOwnership.repointsEnabled`, carried into every plan's
    /// cross-lease context. Off, no plan names a re-point.
    var repointsEnabled = false

    typealias Repoint = RouteSlicePlan.CrossLeasePlan.Repoint

    func apply() throws(Failure) -> Report {
        var repointed: [Repoint] = []
        var protected: [RouteSlicePlan.CrossLeasePlan.PlannedProtection] = []
        return try apply(repointed: &repointed, protected: &protected)
    }

    /// `repointed` ends with the re-points that completed and verified, also
    /// when the apply fails after them, so the caller's table can name their
    /// targets. A re-point that fails marks its holder cleanup pending, and
    /// the apply stops with no further write. `protected` likewise ends with
    /// the cross-lease plan's new protections journaled `applied` (under any
    /// holder), so a failed apply's table still names each one and the
    /// release decides it by need; a record left `intent` is not among them.
    func apply(repointed: inout [Repoint], protected: inout [RouteSlicePlan.CrossLeasePlan.PlannedProtection]) throws(Failure) -> Report {
        try checkTime()
        let original: RouteSlicePlan.Plan
        var context = crossLease
        let firstInput = input(inFlight: [], context: context)
        do { original = try RouteSlicePlan.make(firstInput) } catch { throw .refused(error) }
        // A new record goes under its holder's engine record (the holder
        // rule); a holder the table names no attempt for is refused before
        // any write. The plan never names a re-point that cannot run
        // (disabled, or not `Repoint.executable`); one that does is refused
        // before any write all the same.
        let holders = try newHolders(original)
        if let cross = original.crossLease, cross.repoints.contains(where: { !$0.executable || !repointsEnabled }) {
            throw .refused(.invalidInput)
        }
        // No includes: nothing to install, nothing else to read.
        if original.outcome == .noSplitRoutes {
            try checkTime()
            return Report(plan: original, installed: [], foreignRoutes: [])
        }
        let witnesses = try reusedWitnesses(original.reusedHostRoutes, rows: firstInput.kernelRoutes ?? [])
        // The attempt may already hold only what the table says it holds
        // (its gateway's protection from admission); anything else is not
        // this apply's to build on.
        let held = (crossLease?.ownership.protections ?? []).filter { $0.holder == leaseID }.map(\.record)
        guard ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID).allSatisfy(held.contains) else { throw .changed }
        var installed: [RouteRequest] = []
        // Planned tunnel routes whose key a foreign row now holds, found at a
        // checkpoint before their add or refused with EEXIST: never added,
        // never adopted, reported as foreign skips.
        var foreign: [RouteRequest] = []
        do throws(Failure) {
            let repoints = original.crossLease?.repoints ?? []
            for (index, repoint) in repoints.enumerated() {
                try checkpoint(original, context: context, repointed: Array(repoints[..<index]), installed: [],
                               pending: original.protections, tunnelRoutes: [], foreign: &foreign, witnesses: witnesses)
                guard let holder = repoint.holder == leaseID ? attemptID : holderAttempts[repoint.holder] else { throw .changed }
                if let failure = NetworkOwnership.repoint(repoint, holder: .init(leaseID: repoint.holder, attemptID: holder), ledger: ledger,
                                                          routes: table, proceed: { (try? checkTime()) != nil }) {
                    // The record may be left `changing`, and a live lease
                    // still needs it: the holder stays pending. Only the
                    // guarded cleanup behind the release barrier resolves
                    // it, once every tunnel route that may cover it is gone;
                    // releasing the holder alone is not always enough
                    // (`NetworkOwnership.repoint`).
                    ledger.markCleanupPending(leaseID: repoint.holder, attemptID: holder)
                    throw try Self.failure(failure, time: checkTime)
                }
                repointed.append(repoint)
                context = context?.repointing(repoint)
            }
            for (index, protection) in original.protections.enumerated() {
                try checkpoint(original, context: context, repointed: repoints, installed: Array(original.protections[..<index]),
                               pending: Array(original.protections[index...]), tunnelRoutes: [], foreign: &foreign, witnesses: witnesses)
                // Read fresh: a re-point, or an earlier record, changed it.
                let holder = holders[index]
                var committed = ledger.protectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID)
                var intent = protection
                intent.phase = .intent
                guard ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: committed + [intent]) else {
                    throw .journalWrite
                }
                committed.append(intent)
                do throws(Failure) {
                    guard let request = protection.request else { throw .changed }
                    try checkTime()
                    do { try table.add(request) } catch { throw .routeWrite(error as? RouteTableError ?? .malformed) }
                    guard try observe(request) == .matching else { throw .changed }
                    committed[committed.count - 1].phase = .applied
                    guard ledger.updateProtectionRoutes(leaseID: holder.leaseID, attemptID: holder.attemptID, routes: committed) else {
                        throw .journalWrite
                    }
                } catch {
                    // An `intent` left under another lease's record outlives
                    // this attempt's teardown: that holder stays cleanup
                    // pending (marked inside the section) until the guarded
                    // cleanup behind the release barrier resolves it.
                    if holder.leaseID != leaseID { ledger.markCleanupPending(leaseID: holder.leaseID, attemptID: holder.attemptID) }
                    throw error
                }
                if let planned = original.crossLease?.newProtections[index] { protected.append(planned) }
            }
            try checkpoint(original, context: context, repointed: repoints, installed: original.protections, pending: [], tunnelRoutes: [],
                           foreign: &foreign, witnesses: witnesses)
            for route in original.tunnelRoutes where !foreign.contains(route) {
                try checkTime()
                do {
                    try table.add(route)
                    installed.append(route)
                } catch RouteTableError.exists {
                    foreign.append(route)
                } catch {
                    throw .routeWrite(error as? RouteTableError ?? .malformed)
                }
            }
            try checkpoint(original, context: context, repointed: repoints, installed: original.protections, pending: [],
                           tunnelRoutes: installed, foreign: &foreign, witnesses: witnesses)
            return Report(plan: original, installed: installed, foreignRoutes: foreign)
        } catch {
            rollBack(installed)
            throw error
        }
    }

    typealias Attempt = NetworkOwnership.Attempt

    /// The engine record each new protection is journaled under, in plan
    /// order: this attempt's own, or another holder's attempt as the table
    /// names it. A missing holder refuses the plan before any write.
    private func newHolders(_ plan: RouteSlicePlan.Plan) throws(Failure) -> [Attempt] {
        guard let cross = plan.crossLease else { return plan.protections.map { _ in .init(leaseID: leaseID, attemptID: attemptID) } }
        guard cross.newProtections.map(\.record) == plan.protections else { throw .refused(.invalidInput) }
        var holders: [Attempt] = []
        for planned in cross.newProtections {
            if planned.holder == leaseID { holders.append(.init(leaseID: leaseID, attemptID: attemptID)); continue }
            guard let attempt = holderAttempts[planned.holder] else { throw .refused(.invalidInput) }
            holders.append(.init(leaseID: planned.holder, attemptID: attempt))
        }
        return holders
    }

    /// Removes the tunnel routes this attempt installed, each only while it
    /// still matches exactly. Teardown closing the interface removes them as
    /// well; protections are left to the guarded teardown cleanup.
    private func rollBack(_ routes: [RouteRequest]) {
        for route in routes.reversed() {
            guard let rows = try? table.routes(of: route.prefix.address.family),
                  ProtectionRouteMatcher.observeTunnelRoute(route, in: rows) == .matching else { continue }
            try? table.delete(route)
        }
    }

    /// The applier's failure for a stopped re-point. A `stopped` re-point
    /// reports the stop or deadline as `checkTime` sees it now.
    private static func failure(_ failure: NetworkOwnership.RepointFailure, time: () throws(Failure) -> Void) throws(Failure) -> Failure {
        switch failure {
        case .kindChange, .outsideVerifiedScope: return .refused(.invalidInput)
        case .notHeld, .notMatching, .replacedBeforeChange, .notVerified: return .changed
        case .unreadable: return .unreadable
        case .journalWrite: return .journalWrite
        case .routeWrite(let error): return .routeWrite(error)
        case .stopped:
            try time()
            return .stopped
        }
    }

    // MARK: Checkpoints

    private func checkTime() throws(Failure) {
        // A stale attempt (stopped, or no longer its engine record's) is
        // refused like a stop.
        if stopRequested() || !revalidate() { throw .stopped }
        guard now() < deadline else { throw .deadline }
    }

    /// Fresh inputs with the transaction's cross-lease context (with the
    /// re-points done so far), naming the routes this attempt added so far
    /// as in flight (else their fresh rows would read as foreign).
    private func input(inFlight: [RouteRequest], context: RouteSlicePlan.CrossLeaseContext?) -> RouteSlicePlan.Input {
        var input = inputs()
        if var context {
            context.inFlight = inFlight
            context.repointsEnabled = repointsEnabled
            input.crossLease = context
        }
        return input
    }

    /// `foreign` are planned tunnel routes already known to be held by a
    /// foreign row. A fresh cross-lease plan may additionally skip as foreign
    /// a planned key this attempt has not added yet; when that (with the
    /// counts it reduces) is the only difference, the key joins `foreign` and
    /// the attempt continues. Any other difference is `changed`. The
    /// re-points in `repointed` are done: the original is compared as if it
    /// had planned their targets as shared.
    private func checkpoint(_ original: RouteSlicePlan.Plan, context: RouteSlicePlan.CrossLeaseContext?, repointed: [Repoint],
                            installed: [Route], pending: [Route], tunnelRoutes: [RouteRequest],
                            foreign: inout [RouteRequest], witnesses: [IPAddressLiteral: KernelRoute]) throws(Failure) {
        try checkTime()
        var fresh: RouteSlicePlan.Plan
        let input = input(inFlight: tunnelRoutes, context: context)
        do { fresh = try RouteSlicePlan.make(input) } catch { throw .refused(error) }
        var expected = original
        if !(original.crossLease?.repoints.isEmpty ?? true) {
            expected = Self.settled(original, repointed: repointed)
            fresh = Self.settled(fresh, repointed: [])
        }
        let foreignNow = Set((fresh.crossLease?.skipped ?? []).filter { $0.reason == .foreignRoute }.map(\.prefix))
        let became = original.tunnelRoutes.filter { foreignNow.contains($0.prefix) && !tunnelRoutes.contains($0) && !foreign.contains($0) }
        guard Self.samePolicy(fresh, expected, raced: foreign + became) else { throw .changed }
        foreign += became
        guard let rows = input.kernelRoutes else { throw .unreadable }
        for route in installed {
            guard let request = route.request, ProtectionRouteMatcher.observe(request, in: rows) == .matching else { throw .changed }
        }
        for route in pending {
            guard let request = route.request, ProtectionRouteMatcher.observe(request, in: rows) == .absent else { throw .changed }
        }
        // A shared protection is reused, not written: its row must still
        // match (a re-pointed one at its target). One still to re-point is
        // checked by the re-point step itself, right before its first write.
        for shared in expected.crossLease?.sharedProtections ?? [] {
            guard let request = shared.record.request, ProtectionRouteMatcher.observe(request, in: rows) == .matching else { throw .changed }
        }
        for route in tunnelRoutes where ProtectionRouteMatcher.observeTunnelRoute(route, in: rows) != .matching { throw .changed }
        for (address, witness) in witnesses {
            let host = rows.filter { $0.prefix.length == address.bitWidth && $0.prefix.address == address && !$0.isScoped }
            guard host.count == 1, Self.sameIdentity(host[0], witness) else { throw .changed }
        }
        try checkTime()
    }

    private func observe(_ request: RouteRequest) throws(Failure) -> ProtectionRouteObservation {
        guard let rows = try? table.routes(of: request.prefix.address.family) else { throw .unreadable }
        return ProtectionRouteMatcher.observe(request, in: rows)
    }

    private func reusedWitnesses(_ addresses: [IPAddressLiteral], rows: [KernelRoute]) throws(Failure) -> [IPAddressLiteral: KernelRoute] {
        var witnesses: [IPAddressLiteral: KernelRoute] = [:]
        for address in addresses {
            let host = rows.filter { $0.prefix.length == address.bitWidth && $0.prefix.address == address && !$0.isScoped }
            guard host.count == 1 else { throw .changed }
            witnesses[address] = host[0]
        }
        return witnesses
    }

    /// Plans are compared on what they would install, ignoring journal
    /// phases, including their cross-lease part (owner and foreign skips,
    /// holders, shared protections and counts).
    static func samePolicy(_ a: RouteSlicePlan.Plan, _ b: RouteSlicePlan.Plan) -> Bool {
        func identity(_ routes: [Route]) -> [Route] { routes.map { var r = $0; r.phase = .intent; return r } }
        return a.outcome == b.outcome && a.tunnelRoutes == b.tunnelRoutes && identity(a.protections) == identity(b.protections)
            && a.reusedHostRoutes == b.reusedHostRoutes && a.skipped == b.skipped && a.crossLease == b.crossLease
    }

    /// `fresh` against `original` once the planned tunnel routes in `raced`
    /// are known to be held by foreign rows (refused with EEXIST, or found
    /// foreign before their add): the fresh cross-lease plan must skip exactly
    /// those keys as foreign and otherwise equal the original without them.
    /// A single-lease plan never looks at keys, so it compares as is.
    static func samePolicy(_ fresh: RouteSlicePlan.Plan, _ original: RouteSlicePlan.Plan, raced: [RouteRequest]) -> Bool {
        guard !raced.isEmpty, let cross = original.crossLease else { return samePolicy(fresh, original) }
        let keys = Set(raced.map(\.prefix))
        guard let freshCross = fresh.crossLease, raced.allSatisfy(original.tunnelRoutes.contains) else { return false }
        let racedSkips = freshCross.skipped.filter { keys.contains($0.prefix) }
        guard racedSkips.count == keys.count, racedSkips.allSatisfy({ $0.reason == .foreignRoute }) else { return false }
        var actual = fresh
        actual.crossLease = freshCross.replacing(skipped: freshCross.skipped.filter { !keys.contains($0.prefix) })
        let expected = RouteSlicePlan.Plan(
            outcome: original.outcome, tunnelRoutes: original.tunnelRoutes.filter { !keys.contains($0.prefix) },
            protections: original.protections, reusedHostRoutes: original.reusedHostRoutes, skipped: original.skipped,
            dnsServersNotApplied: original.dnsServersNotApplied, dnsDomainsNotApplied: original.dnsDomainsNotApplied,
            crossLease: cross.replacing(skipped: cross.skipped, routeCount: cross.routeCount - keys.count,
                                        helperRouteCount: cross.helperRouteCount - keys.count))
        return samePolicy(actual, expected)
    }

    /// `plan` with the re-points in `repointed` done: each becomes a shared
    /// protection of its target as `applied`; the others stay re-points.
    /// Shared protections are ordered by destination, since a fresh plan
    /// lists a re-pointed record where the re-point was.
    static func settled(_ plan: RouteSlicePlan.Plan, repointed: [Repoint]) -> RouteSlicePlan.Plan {
        guard let cross = plan.crossLease else { return plan }
        let shared = cross.sharedProtections + repointed.map { .init(record: $0.applied, holder: $0.holder, references: $0.references) }
        var settled = plan
        settled.crossLease = RouteSlicePlan.CrossLeasePlan(
            skipped: cross.skipped, newProtections: cross.newProtections,
            sharedProtections: shared.sorted { $0.record.destination < $1.record.destination },
            repoints: cross.repoints.filter { !repointed.contains($0) }, unprotectedOtherRoutes: cross.unprotectedOtherRoutes,
            possiblyCapturedTargets: cross.possiblyCapturedTargets, routeCount: cross.routeCount, helperRouteCount: cross.helperRouteCount)
        return settled
    }

    static func sameIdentity(_ a: KernelRoute, _ b: KernelRoute) -> Bool {
        a.prefix == b.prefix && a.gateway == b.gateway && a.interfaceIndex == b.interfaceIndex
            && a.flags & ProtectionRouteMatcher.semanticFlags == b.flags & ProtectionRouteMatcher.semanticFlags
    }
}

extension RouteSlicePlan.CrossLeaseContext {
    /// The context once `repoint` is verified: the holder's installed record
    /// is the target, `applied`; its references are unchanged.
    func repointing(_ repoint: RouteSlicePlan.CrossLeasePlan.Repoint) -> Self {
        var ownership = self.ownership
        for (index, installed) in ownership.protections.enumerated() where installed.record == repoint.current {
            ownership.protections[index] = .init(holder: installed.holder, record: repoint.applied, references: installed.references)
        }
        return Self(leases: leases, ownership: ownership, inFlight: inFlight)
    }
}

extension RouteSlicePlan.CrossLeasePlan {
    func replacing(skipped: [Skipped], routeCount: Int? = nil, helperRouteCount: Int? = nil) -> Self {
        Self(skipped: skipped, newProtections: newProtections, sharedProtections: sharedProtections, repoints: repoints,
             unprotectedOtherRoutes: unprotectedOtherRoutes, possiblyCapturedTargets: possiblyCapturedTargets,
             routeCount: routeCount ?? self.routeCount, helperRouteCount: helperRouteCount ?? self.helperRouteCount)
    }
}
