import Darwin
import Foundation
import PrivilegedIPC
import VPNCore

/// System facts the route plan needs besides the routing table. Nil is an
/// unknown read, distinct from a known empty one.
protocol NetworkSnapshotReader: Sendable {
    func localNetworks() -> [IPPrefix]?
    func systemResolvers() -> [IPAddressLiteral]?
}

struct SystemNetworkSnapshotReader: NetworkSnapshotReader {
    func localNetworks() -> [IPPrefix]? { try? LocalNetworks.subnets(LocalNetworks.readRecords()) }
    func systemResolvers() -> [IPAddressLiteral]? { try? SystemResolvers.read() }
}

struct UnknownNetworkSnapshotReader: NetworkSnapshotReader {
    func localNetworks() -> [IPPrefix]? { nil }
    func systemResolvers() -> [IPAddressLiteral]? { nil }
}

/// Route slice S4: applies one engine's route plan. Protections first, each
/// journaled as `intent` before its add and `applied` after a fresh dump
/// shows it matching; then the tunnel routes. At every checkpoint (before
/// each protection, before the tunnel routes, and before the engine is
/// reported up) it requires: the deadline not passed and no stop requested;
/// every shared protection's row still matching;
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
    }

    struct Report: Equatable, Sendable {
        let plan: RouteSlicePlan.Plan
        /// Tunnel routes that were installed.
        let installed: [RouteRequest]
        /// Planned tunnel routes not added because a foreign route holds the
        /// key: refused with EEXIST, or found foreign at a checkpoint first.
        let foreignRoutes: [RouteRequest]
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

    func apply() throws(Failure) -> Report {
        try checkTime()
        let original: RouteSlicePlan.Plan
        let firstInput = input(inFlight: [])
        do { original = try RouteSlicePlan.make(firstInput) } catch { throw .refused(error) }
        // Holder writes into another lease's record are a later step.
        if let cross = original.crossLease, cross.newProtections.contains(where: { $0.holder != leaseID }) || !cross.repoints.isEmpty {
            throw .refused(.invalidInput)
        }
        // No includes: nothing to install, nothing else to read.
        if original.outcome == .noSplitRoutes {
            try checkTime()
            return Report(plan: original, installed: [], foreignRoutes: [])
        }
        let witnesses = try reusedWitnesses(original.reusedHostRoutes, rows: firstInput.kernelRoutes ?? [])
        var committed: [Route] = ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID)
        // The attempt may already hold only what the table says it holds
        // (its gateway's protection from admission); anything else is not
        // this apply's to build on.
        let held = (crossLease?.ownership.protections ?? []).filter { $0.holder == leaseID }.map(\.record)
        guard committed.allSatisfy(held.contains) else { throw .changed }
        var installed: [RouteRequest] = []
        // Planned tunnel routes whose key a foreign row now holds, found at a
        // checkpoint before their add or refused with EEXIST: never added,
        // never adopted, reported as foreign skips.
        var foreign: [RouteRequest] = []
        do throws(Failure) {
            for (index, protection) in original.protections.enumerated() {
                try checkpoint(original, installed: Array(original.protections[..<index]),
                               pending: Array(original.protections[index...]), tunnelRoutes: [], foreign: &foreign, witnesses: witnesses)
                var intent = protection
                intent.phase = .intent
                guard ledger.updateProtectionRoutes(leaseID: leaseID, attemptID: attemptID, routes: committed + [intent]) else { throw .journalWrite }
                committed.append(intent)
                guard let request = protection.request else { throw .changed }
                try checkTime()
                do { try table.add(request) } catch { throw .routeWrite(error as? RouteTableError ?? .malformed) }
                guard try observe(request) == .matching else { throw .changed }
                committed[committed.count - 1].phase = .applied
                guard ledger.updateProtectionRoutes(leaseID: leaseID, attemptID: attemptID, routes: committed) else { throw .journalWrite }
            }
            try checkpoint(original, installed: original.protections, pending: [], tunnelRoutes: [], foreign: &foreign, witnesses: witnesses)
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
            try checkpoint(original, installed: original.protections, pending: [], tunnelRoutes: installed, foreign: &foreign, witnesses: witnesses)
            return Report(plan: original, installed: installed, foreignRoutes: foreign)
        } catch {
            rollBack(installed)
            throw error
        }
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

    // MARK: Checkpoints

    private func checkTime() throws(Failure) {
        // A stale attempt (stopped, or no longer its engine record's) is
        // refused like a stop.
        if stopRequested() || !revalidate() { throw .stopped }
        guard now() < deadline else { throw .deadline }
    }

    /// Fresh inputs with the transaction's cross-lease context, naming the
    /// routes this attempt added so far as in flight (else their fresh rows
    /// would read as foreign).
    private func input(inFlight: [RouteRequest]) -> RouteSlicePlan.Input {
        var input = inputs()
        if var context = crossLease {
            context.inFlight = inFlight
            input.crossLease = context
        }
        return input
    }

    /// `foreign` are planned tunnel routes already known to be held by a
    /// foreign row. A fresh cross-lease plan may additionally skip as foreign
    /// a planned key this attempt has not added yet; when that (with the
    /// counts it reduces) is the only difference, the key joins `foreign` and
    /// the attempt continues. Any other difference is `changed`.
    private func checkpoint(_ original: RouteSlicePlan.Plan, installed: [Route], pending: [Route], tunnelRoutes: [RouteRequest],
                            foreign: inout [RouteRequest], witnesses: [IPAddressLiteral: KernelRoute]) throws(Failure) {
        try checkTime()
        let fresh: RouteSlicePlan.Plan
        let input = input(inFlight: tunnelRoutes)
        do { fresh = try RouteSlicePlan.make(input) } catch { throw .refused(error) }
        let foreignNow = Set((fresh.crossLease?.skipped ?? []).filter { $0.reason == .foreignRoute }.map(\.prefix))
        let became = original.tunnelRoutes.filter { foreignNow.contains($0.prefix) && !tunnelRoutes.contains($0) && !foreign.contains($0) }
        guard Self.samePolicy(fresh, original, raced: foreign + became) else { throw .changed }
        foreign += became
        guard let rows = input.kernelRoutes else { throw .unreadable }
        for route in installed {
            guard let request = route.request, ProtectionRouteMatcher.observe(request, in: rows) == .matching else { throw .changed }
        }
        for route in pending {
            guard let request = route.request, ProtectionRouteMatcher.observe(request, in: rows) == .absent else { throw .changed }
        }
        // A shared protection is reused, not written: its row must still match.
        for shared in original.crossLease?.sharedProtections ?? [] {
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

    static func sameIdentity(_ a: KernelRoute, _ b: KernelRoute) -> Bool {
        a.prefix == b.prefix && a.gateway == b.gateway && a.interfaceIndex == b.interfaceIndex
            && a.flags & ProtectionRouteMatcher.semanticFlags == b.flags & ProtectionRouteMatcher.semanticFlags
    }
}

extension RouteSlicePlan.CrossLeasePlan {
    func replacing(skipped: [Skipped], routeCount: Int? = nil, helperRouteCount: Int? = nil) -> Self {
        Self(skipped: skipped, newProtections: newProtections, sharedProtections: sharedProtections, repoints: repoints,
             unprotectedOtherRoutes: unprotectedOtherRoutes, possiblyCapturedTargets: possiblyCapturedTargets,
             routeCount: routeCount ?? self.routeCount, helperRouteCount: helperRouteCount ?? self.helperRouteCount)
    }
}
