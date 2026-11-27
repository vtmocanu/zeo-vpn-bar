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
/// a fresh replan equal to the original; every installed protection still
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
        /// Tunnel routes refused with EEXIST: a foreign route holds the key.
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

    func apply() throws(Failure) -> Report {
        try checkTime()
        let original: RouteSlicePlan.Plan
        let firstInput = inputs()
        do { original = try RouteSlicePlan.make(firstInput) } catch { throw .refused(error) }
        // No includes: nothing to install, nothing else to read.
        if original.outcome == .noSplitRoutes {
            try checkTime()
            return Report(plan: original, installed: [], foreignRoutes: [])
        }
        let witnesses = try reusedWitnesses(original.reusedHostRoutes, rows: firstInput.kernelRoutes ?? [])
        var committed: [Route] = ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID)
        guard committed.isEmpty else { throw .changed }
        var installed: [RouteRequest] = []
        do throws(Failure) {
            for (index, protection) in original.protections.enumerated() {
                try checkpoint(original, installed: Array(original.protections[..<index]),
                               pending: Array(original.protections[index...]), tunnelRoutes: [], witnesses: witnesses)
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
            try checkpoint(original, installed: original.protections, pending: [], tunnelRoutes: [], witnesses: witnesses)
            var foreign: [RouteRequest] = []
            for route in original.tunnelRoutes {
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
            try checkpoint(original, installed: original.protections, pending: [], tunnelRoutes: installed, witnesses: witnesses)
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
        if stopRequested() { throw .stopped }
        guard now() < deadline else { throw .deadline }
    }

    private func checkpoint(_ original: RouteSlicePlan.Plan, installed: [Route], pending: [Route], tunnelRoutes: [RouteRequest],
                            witnesses: [IPAddressLiteral: KernelRoute]) throws(Failure) {
        try checkTime()
        let fresh: RouteSlicePlan.Plan
        let input = inputs()
        do { fresh = try RouteSlicePlan.make(input) } catch { throw .refused(error) }
        guard Self.samePolicy(fresh, original) else { throw .changed }
        guard let rows = input.kernelRoutes else { throw .unreadable }
        for route in installed {
            guard let request = route.request, ProtectionRouteMatcher.observe(request, in: rows) == .matching else { throw .changed }
        }
        for route in pending {
            guard let request = route.request, ProtectionRouteMatcher.observe(request, in: rows) == .absent else { throw .changed }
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

    /// Plans are compared on what they would install, ignoring journal phases.
    static func samePolicy(_ a: RouteSlicePlan.Plan, _ b: RouteSlicePlan.Plan) -> Bool {
        func identity(_ routes: [Route]) -> [Route] { routes.map { var r = $0; r.phase = .intent; return r } }
        return a.outcome == b.outcome && a.tunnelRoutes == b.tunnelRoutes && identity(a.protections) == identity(b.protections)
            && a.reusedHostRoutes == b.reusedHostRoutes && a.skipped == b.skipped
    }

    static func sameIdentity(_ a: KernelRoute, _ b: KernelRoute) -> Bool {
        a.prefix == b.prefix && a.gateway == b.gateway && a.interfaceIndex == b.interfaceIndex
            && a.flags & ProtectionRouteMatcher.semanticFlags == b.flags & ProtectionRouteMatcher.semanticFlags
    }
}
