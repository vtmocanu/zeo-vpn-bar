import PrivilegedIPC
import VPNCore

/// M2: the gateway check at a route-slice engine's admission, before its
/// runner launches. Pure, like the plans; the serial network section
/// supplies every read. Its own entry point, because a lease whose metadata
/// carries no split includes never reaches the cross-lease plan.
///
/// The gateway is covered when an unscoped row on any helper tunnel contains
/// it: another lease's installed tunnel route, or a row no lease accounts
/// for (a possibly captured gateway is treated as covered). A covered
/// gateway is protected through the fresh underlying selection before the
/// launch; if it cannot be, the start is refused and nothing else changes.
enum RouteSliceAdmission {
    enum Decision: Equatable, Sendable {
        /// No helper route covers the gateway: admission is as before M2.
        case notCovered
        /// Covered, and an existing foreign host route already carries the
        /// gateway on the underlying path: reused, never acquired.
        case reusesForeignHost
        /// Covered, and an installed protection with the same route exists
        /// (another live lease shares the gateway): reference it.
        case share(RouteSlicePlan.InstalledProtection)
        /// Covered: install this record (`intent`) under the new lease, the
        /// gateway's owner, before the launch.
        case install(LeaseJournalSnapshot.ProtectionRoute)
        /// Covered, and it cannot be protected: no usable or an ambiguous
        /// underlying selection, its key held by a helper host row or by a
        /// record that differs, or a route bound exceeded. Refuse the start.
        case unprotectable
    }

    struct Input: Sendable {
        let leaseID: LeaseID
        let gateway: IPAddressLiteral
        /// Every helper tunnel: the table's, this lease's when known, and
        /// every journaled engine's present interface.
        let helperTunnelInterfaces: Set<UInt32>
        let kernelRoutes: [KernelRoute]?
        let journaledProtections: [LeaseJournalSnapshot.ProtectionRoute]
        let ownership: RouteSlicePlan.OwnershipView
    }

    /// Every helper tunnel index for the check, or nil when one cannot be
    /// established: the table's leases, this lease's own tunnel, and every
    /// other journaled engine's interface. An absent interface carries no
    /// row and is skipped; one present (or of unknown presence) whose index
    /// cannot be read, or an unreadable own index, refuses: the dump could
    /// not show the gateway uncovered.
    static func helperTunnels(table: Set<UInt32>, ownIndex: UInt32?, ownUnit: Int, journaledUnits: [Int],
                              presence: any InterfacePresenceObserver) -> Set<UInt32>? {
        guard let ownIndex else { return nil }
        var tunnels = table.union([ownIndex])
        for unit in journaledUnits where unit != ownUnit {
            let name = "utun\(unit)"
            if presence.observe(name) == .absent { continue }
            guard let index = presence.index(of: name) else { return nil }
            tunnels.insert(index)
        }
        return tunnels
    }

    static func decide(_ input: Input, operationLimit: Int = RouteSlicePlan.operationLimit) throws(RouteSlicePlan.Refusal) -> Decision {
        guard let kernelRoutes = input.kernelRoutes else { throw .routesUnknown }
        guard kernelRoutes.count <= RouteSlicePlan.maximumKernelRoutes,
              input.journaledProtections.count <= RouteSlicePlan.maximumJournaledProtections,
              input.helperTunnelInterfaces.count <= RouteSlicePlan.maximumHelperTunnels,
              input.ownership.tunnelRoutes.count <= RouteSlicePlan.maximumHelperRoutes,
              input.ownership.protections.count <= RouteSlicePlan.maximumJournaledProtections else { throw .limitExceeded }
        guard input.helperTunnelInterfaces.allSatisfy((1...UInt32(UInt16.max)).contains) else { throw .invalidInput }
        let gateway = input.gateway
        let covering = kernelRoutes.filter {
            !$0.isScoped && input.helperTunnelInterfaces.contains($0.interfaceIndex) && RoutePrefixArithmetic.contains($0.prefix, address: gateway)
        }
        guard !covering.isEmpty else { return .notCovered }

        let requests = try RouteSlicePlan.journaledRequests(input.journaledProtections)
        let rows = KernelRouteSnapshot.routes(kernelRoutes)
        var budget: ProtectedRouteModel.OperationBudget
        do { budget = try .init(limit: operationLimit) } catch { throw .invalidInput }
        let owned = try RouteSlicePlan.helperOwnedRowIDs(kernelRoutes, rows: rows, requests: requests, budget: &budget)
        let snapshot = ProtectedRouteModel.Snapshot(
            routes: rows, helperOwnedRouteIDs: owned, helperTunnelInterfaces: input.helperTunnelInterfaces,
            gateways: [.init(leaseID: input.leaseID, address: gateway)], systemResolvers: [])
        let installed = covering.map { ProtectedRouteModel.Candidate(leaseID: input.leaseID, prefix: $0.prefix) }
        let result: ProtectedRouteModel.Result
        do {
            result = try ProtectedRouteModel.evaluate(
                [], installed: installed, snapshot: snapshot,
                inputLimit: rows.count + owned.count + input.helperTunnelInterfaces.count + installed.count + 1, budget: &budget)
        } catch { throw .limitExceeded }
        guard let protection = result.protections.first(where: { $0.address == gateway }) else { return .unprotectable }
        let destination = "\(gateway.rawValue)/\(gateway.bitWidth)"
        // Any journaled record at the key comes first, held by a live lease or
        // not: a row there is not foreign state to reuse. Only a verified
        // share of a live lease's record may proceed; a record no live lease
        // holds is refused. A foreign host is reused only with no record.
        let existing = input.ownership.protections.first { $0.record.destination == destination }
        let journaledAtKey = input.journaledProtections.contains { $0.destination == destination }
        guard existing != nil || !journaledAtKey else { return .unprotectable }
        if protection.reusesForeignHost && existing == nil { return .reusesForeignHost }
        guard !protection.reusesForeignHost else { return .unprotectable }
        let record = try RouteSlicePlan.record(protection)
        if let existing {
            // A record that differs would need a re-point (a later step). One
            // to share must still be journaled as applied and stand in the
            // fresh dump as exactly one matching row; otherwise the table
            // names a protection that is not there.
            guard RouteSlicePlan.sameRoute(existing.record, record), existing.record.phase == .applied,
                  input.journaledProtections.contains(existing.record), let request = existing.record.request,
                  ProtectionRouteMatcher.observe(request, in: kernelRoutes) == .matching else { return .unprotectable }
            return .share(existing)
        }
        // One more helper route past the helper-wide bound cannot be written.
        guard input.ownership.tunnelRoutes.count + input.ownership.protections.count + 1 <= RouteSlicePlan.maximumHelperRoutes,
              (try? LeaseJournalCodec.validateNetwork(.init(protectionRoutes: [record]))) != nil else { return .unprotectable }
        return .install(record)
    }
}
