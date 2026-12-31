import PrivilegedIPC
import VPNCore

/// M2 step 2: what releasing one lease does to the routes of the others.
/// Pure: every read is supplied, taken after the released lease's runner is
/// reaped and its interface is gone (its tunnel routes went with it). The
/// steps follow execution order: transfer the records other leases still
/// need, delete the ones nobody needs, then take over freed routes lease by
/// lease in connection order. A takeover only adds; a re-plan that would drop
/// an installed route is refused for that lease. Nothing here ends a lease.
enum RouteReleasePlan {
    enum Refusal: Error, Equatable, Sendable {
        case localNetworksUnknown, resolversUnknown, routesUnknown
        /// Inconsistent facts (unknown lease, duplicate, wrong order).
        case invalidInput
        /// A kernel row is still on the released tunnel: not yet released.
        case releaseIncomplete
        case limitExceeded
    }

    /// A remaining connected lease, as its own plan input needs it.
    struct LeaseContext: Sendable {
        let leaseID: LeaseID
        let metadata: EngineNetworkMetadata
        let leftOutRoutes: [IPPrefix]
        let addedRoutes: [IPPrefix]
        /// Routes a local network took out of the attempt: never planned again.
        var withheld: Set<IPPrefix> = []
        let tunnelIndex: UInt32
    }

    struct Input: Sendable {
        /// Nil: no lease leaves, and the plan only says what the protections
        /// need now (`NetworkOwnership.Table.follow`).
        let releasing: LeaseID?
        let releasedTunnelIndex: UInt32?
        /// Every live lease before the release, in connection order, the
        /// releasing one included.
        let leases: [RouteSlicePlan.LiveLease]
        /// The table before the release.
        let ownership: RouteSlicePlan.OwnershipView
        /// The connected leases to re-plan, in connection order. Leases still
        /// connecting are live (their gateways count) but take nothing over.
        let remaining: [LeaseContext]
        /// Every remaining helper tunnel and host address.
        let helperTunnelInterfaces: Set<UInt32>
        let helperTunnelHosts: [IPAddressLiteral]
        let localNetworks: [IPPrefix]?
        let systemResolvers: [IPAddressLiteral]?
        let kernelRoutes: [KernelRoute]?
        /// Every journaled protection of every engine, as before the release.
        let journaledProtections: [LeaseJournalSnapshot.ProtectionRoute]
        /// Whether the executor runs same-kind re-points
        /// (`NetworkOwnership.repointsEnabled`); takeover plans follow it.
        var executesRepoints = false
    }

    /// A record the releasing lease holds that another lease still needs.
    struct Transfer: Equatable, Sendable {
        let record: LeaseJournalSnapshot.ProtectionRoute
        let from: LeaseID
        let to: LeaseID
    }

    /// A protection kept after the release, with its holder (after transfer)
    /// and the leases that now reference it.
    struct Retained: Equatable, Sendable {
        let record: LeaseJournalSnapshot.ProtectionRoute
        let holder: LeaseID
        let references: [LeaseID]
    }

    struct Pending: Equatable, Sendable {
        enum Reason: Equatable, Sendable {
            /// A surviving owned route covers it, but no next hop can be
            /// selected now (no usable or an ambiguous underlying route).
            case unresolvedNextHop
            /// No owned route covers it, but an unscoped row on a surviving
            /// helper tunnel does (for example a covering route that lost its
            /// ownership match): traffic may still be captured by that
            /// tunnel. Such a row is never evidence of ownership.
            case unownedTunnelCoverage
        }
        let retained: Retained
        let reason: Reason
    }

    /// A protection nobody needs any more, held by anyone. Deleted by the
    /// guarded cleanup; the covering routes are already gone.
    struct Deletion: Equatable, Sendable {
        let record: LeaseJournalSnapshot.ProtectionRoute
        let holder: LeaseID
    }

    enum TakeoverRefusal: Equatable, Sendable {
        /// The re-plan would drop these installed routes; nothing is changed.
        case wouldRemove([IPPrefix])
        case plan(RouteSlicePlan.Refusal)
    }

    struct Takeover: Equatable, Sendable {
        /// Tunnel routes to add, in plan order.
        let additions: [RouteRequest]
        /// The full re-plan: installed routes plus additions, skips (overCap
        /// for anything beyond a cap) and protections to add first.
        let plan: RouteSlicePlan.Plan
    }

    enum TakeoverOutcome: Equatable, Sendable {
        /// Nothing to add or install. The refreshed re-plan is kept: a freed
        /// prefix that still cannot be added shows its current reason (for
        /// example `overCap`, or a foreign row at the key).
        case unchanged(RouteSlicePlan.Plan)
        case added(Takeover)
        case refused(TakeoverRefusal)
        /// Not planned: the release left protections pending, and a takeover
        /// could make a pending destination protectable again and touch it.
        /// No additions, protections or re-points; re-plan once cleared.
        case deferred(DeferralReason)
    }

    enum DeferralReason: Equatable, Sendable {
        case releaseCleanupPending
    }

    struct LeaseTakeover: Equatable, Sendable {
        let leaseID: LeaseID
        let outcome: TakeoverOutcome
        /// The table this re-plan assumed: the release's transfers, deletions
        /// and installs plus every earlier takeover in this plan applied as
        /// planned. An executor whose verified table differs (an earlier step
        /// failed) must re-plan from verified state instead of applying this.
        let assumes: RouteSlicePlan.OwnershipView
    }

    struct Plan: Equatable, Sendable {
        let transfers: [Transfer]
        let deletions: [Deletion]
        let retained: [Retained]
        /// Retained protections that are kept without a verified basis, so
        /// cleanup stays pending for them. Never deleted, never re-pointed.
        let pending: [Pending]
        var cleanupPending: Bool { !pending.isEmpty }
        /// Retained protections whose fresh underlying selection differs from
        /// the journaled next hop. Executed before the installs, only while
        /// re-pointing is enabled and no record is pending; a gateway kind
        /// change is never executed. An unexecuted one keeps its stale next
        /// hop, its holder stays cleanup pending, and a takeover needing it
        /// is refused.
        let repoints: [RouteSlicePlan.CrossLeasePlan.Repoint]
        /// Protections the remaining table needs that no record holds yet.
        let installs: [RouteSlicePlan.CrossLeasePlan.PlannedProtection]
        let takeovers: [LeaseTakeover]
        /// The table after every planned takeover succeeds.
        let ownership: RouteSlicePlan.OwnershipView
    }

    static func make(_ input: Input, maximumTunnelRoutes cap: Int = RouteSlicePlan.maximumTunnelRoutes,
                     operationLimit: Int = RouteSlicePlan.operationLimit) throws(Refusal) -> Plan {
        guard let localNetworks = input.localNetworks else { throw .localNetworksUnknown }
        guard let resolvers = input.systemResolvers else { throw .resolversUnknown }
        guard let kernelRoutes = input.kernelRoutes else { throw .routesUnknown }
        guard kernelRoutes.count <= RouteSlicePlan.maximumKernelRoutes,
              input.journaledProtections.count <= RouteSlicePlan.maximumJournaledProtections,
              input.leases.count <= RouteSlicePlan.maximumLiveLeases,
              input.ownership.tunnelRoutes.count <= RouteSlicePlan.maximumHelperRoutes,
              input.ownership.protections.count <= RouteSlicePlan.maximumJournaledProtections,
              input.helperTunnelInterfaces.count <= RouteSlicePlan.maximumHelperTunnels,
              input.helperTunnelHosts.count <= RouteSlicePlan.maximumHelperTunnelHosts,
              localNetworks.count <= RouteSlicePlan.maximumLocalNetworks,
              resolvers.count <= RouteSlicePlan.maximumSystemResolvers else { throw .limitExceeded }
        let leases = input.leases.filter { $0.leaseID != input.releasing }
        let ids = leases.map(\.leaseID)
        let rank = Dictionary(ids.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        let remainingIDs = input.remaining.map(\.leaseID)
        guard rank.count == ids.count, leases.count + (input.releasing == nil ? 0 : 1) == input.leases.count,
              Set(remainingIDs).count == remainingIDs.count, remainingIDs.allSatisfy({ rank[$0] != nil }),
              zip(remainingIDs, remainingIDs.dropFirst()).allSatisfy({ rank[$0.0]! < rank[$0.1]! }),
              !input.remaining.contains(where: { $0.tunnelIndex == input.releasedTunnelIndex }),
              input.ownership.tunnelRoutes.allSatisfy({ $0.owner == input.releasing || rank[$0.owner] != nil }),
              input.ownership.protections.allSatisfy({ $0.holder == input.releasing || rank[$0.holder] != nil })
        else { throw .invalidInput }
        guard !kernelRoutes.contains(where: { $0.interfaceIndex == input.releasedTunnelIndex }) else { throw .releaseIncomplete }

        // 1. The table without the releasing lease's routes.
        let routes = input.ownership.tunnelRoutes.filter { $0.owner != input.releasing }
        let requests: [RouteRequest]
        do { requests = try RouteSlicePlan.journaledRequests(input.journaledProtections) } catch { throw .invalidInput }
        guard input.ownership.protections.allSatisfy({ input.journaledProtections.contains($0.record) && $0.record.phase == .applied })
        else { throw .invalidInput }
        let rows = KernelRouteSnapshot.routes(kernelRoutes)
        var budget: ProtectedRouteModel.OperationBudget
        do { budget = try .init(limit: operationLimit) } catch { throw .invalidInput }
        let owned: Set<UInt64>
        do { owned = try RouteSlicePlan.helperOwnedRowIDs(kernelRoutes, rows: rows, requests: requests, budget: &budget) } catch {
            throw .limitExceeded
        }
        guard routes.allSatisfy({ input.helperTunnelInterfaces.contains($0.route.interfaceIndex) }) else { throw .invalidInput }

        // 2. What the remaining table needs, with the remaining gateways.
        // Need is coverage by a remaining route whose row is present (a stale
        // entry is no evidence of a route), decided before and independently
        // of selecting a next hop.
        let snapshot = ProtectedRouteModel.Snapshot(
            routes: rows, helperOwnedRouteIDs: owned, helperTunnelInterfaces: input.helperTunnelInterfaces,
            gateways: leases.map { .init(leaseID: $0.leaseID, address: $0.gatewayAddress) }, systemResolvers: resolvers)
        var rowsAtKey: [IPPrefix: [KernelRoute]] = [:]
        for row in kernelRoutes where !row.isScoped { rowsAtKey[row.prefix, default: []].append(row) }
        let present = routes.filter {
            ProtectionRouteMatcher.observeTunnelRoute($0.route, in: rowsAtKey[$0.route.prefix] ?? []) == .matching
        }
        do { try budget.consume(kernelRoutes.count + routes.count) } catch { throw .limitExceeded }
        let installed = present.map { ProtectedRouteModel.Candidate(leaseID: $0.owner, prefix: $0.route.prefix) }
        let need: ProtectedRouteModel.Result
        do {
            need = try ProtectedRouteModel.evaluate(
                [], installed: installed, snapshot: snapshot,
                inputLimit: rows.count + owned.count + input.helperTunnelInterfaces.count + leases.count + resolvers.count + installed.count,
                budget: &budget)
        } catch { throw .limitExceeded }
        var needed: [String: ProtectedRouteModel.Protection] = [:]
        var neededOrder: [String] = []
        for protection in need.protections where !protection.reusesForeignHost {
            let destination = "\(protection.address.rawValue)/\(protection.address.bitWidth)"
            needed[destination] = protection
            neededOrder.append(destination)
        }
        // Possible forwarding coverage, separate from ownership: any unscoped
        // row on a surviving helper tunnel that contains a protected target
        // (a remaining live gateway or a system resolver).
        let tunnelRows = kernelRoutes.filter { !$0.isScoped && input.helperTunnelInterfaces.contains($0.interfaceIndex) }
        let tunnelOwners = Dictionary(input.remaining.map { ($0.tunnelIndex, $0.leaseID) }, uniquingKeysWith: { first, _ in first })
        let protectedTargets = Set(leases.map(\.gatewayAddress) + resolvers)
        func possibleCoverage(_ address: IPAddressLiteral) throws(Refusal) -> [LeaseID]? {
            guard protectedTargets.contains(address) else { return nil }
            do { try budget.consume(tunnelRows.count) } catch { throw .limitExceeded }
            let covering = tunnelRows.filter { RoutePrefixArithmetic.contains($0.prefix, address: address) }
            guard !covering.isEmpty else { return nil }
            var references = leases.filter { $0.gatewayAddress == address }.map(\.leaseID)
            for row in covering {
                if let owner = tunnelOwners[row.interfaceIndex], !references.contains(owner) { references.append(owner) }
            }
            return references
        }
        var coveredUnresolved: [String: ProtectedRouteModel.UnresolvedTarget] = [:]
        for target in need.unresolvedCovered {
            coveredUnresolved["\(target.address.rawValue)/\(target.address.bitWidth)"] = target
        }

        // 3. Transfers, deletions and re-points for every existing record.
        var transfers: [Transfer] = []
        var deletions: [Deletion] = []
        var retained: [Retained] = []
        var pending: [Pending] = []
        var repoints: [RouteSlicePlan.CrossLeasePlan.Repoint] = []
        var held: Set<String> = []
        func keep(_ existing: RouteSlicePlan.InstalledProtection, address: IPAddressLiteral,
                  references: [LeaseID]) -> Retained {
            var holder = existing.holder
            // A record kept on possible coverage may have no covering lease:
            // the earliest live lease holds it; with none left it stays under
            // the releasing engine, whose record then cannot be cleared.
            if let releasing = input.releasing, holder == releasing,
               let next = RouteSlicePlan.holder(for: address, references: references, leases: leases) ?? leases.first?.leaseID {
                transfers.append(.init(record: existing.record, from: releasing, to: next))
                holder = next
            }
            let kept = Retained(record: existing.record, holder: holder, references: references)
            retained.append(kept)
            return kept
        }
        for existing in input.ownership.protections {
            let destination = existing.record.destination
            if let target = coveredUnresolved[destination] {
                // Still covered, no next hop to verify against: keep it as is.
                pending.append(.init(retained: keep(existing, address: target.address, references: target.references),
                                     reason: .unresolvedNextHop))
                continue
            }
            if needed[destination] == nil, let address = existing.record.request?.prefix.address,
               let references = try possibleCoverage(address) {
                pending.append(.init(retained: keep(existing, address: address, references: references), reason: .unownedTunnelCoverage))
                continue
            }
            guard let protection = needed[destination] else {
                deletions.append(.init(record: existing.record, holder: existing.holder))
                continue
            }
            held.insert(destination)
            let kept = keep(existing, address: protection.address, references: protection.references)
            let holder = kept.holder
            let fresh: LeaseJournalSnapshot.ProtectionRoute
            do { fresh = try RouteSlicePlan.record(protection) } catch { throw .invalidInput }
            if !RouteSlicePlan.sameRoute(existing.record, fresh) {
                repoints.append(.init(current: existing.record, target: fresh, holder: holder, references: protection.references))
            }
        }
        var installs: [RouteSlicePlan.CrossLeasePlan.PlannedProtection] = []
        for destination in neededOrder where !held.contains(destination) {
            let protection = needed[destination]!
            guard let holder = RouteSlicePlan.holder(for: protection.address, references: protection.references, leases: leases) else {
                throw .invalidInput
            }
            let fresh: LeaseJournalSnapshot.ProtectionRoute
            do { fresh = try RouteSlicePlan.record(protection) } catch { throw .invalidInput }
            installs.append(.init(record: fresh, holder: holder, references: protection.references))
        }

        // 4. Takeover in connection order, each against the table the earlier
        // takeovers leave. Records planned in this call are simulated as
        // applied so later leases share them instead of adding them twice.
        var simulatedJournal = input.journaledProtections
        // Planned routes are simulated as present, so later leases see them
        // as installed (covering), not as stale entries.
        var simulatedRows = kernelRoutes
        // The re-points the executor runs (`Repoint.executable`, nothing
        // pending) are simulated as done: the holder's record and its row
        // carry the target, so no takeover plans them again.
        let executed = input.executesRepoints && pending.isEmpty ? repoints.filter(\.executable) : []
        func settled(_ record: LeaseJournalSnapshot.ProtectionRoute) -> LeaseJournalSnapshot.ProtectionRoute {
            executed.first { $0.current == record }?.applied ?? record
        }
        for repoint in executed {
            guard let current = repoint.current.request, let target = repoint.target.request else { throw .invalidInput }
            do { try budget.consume(simulatedRows.count + simulatedJournal.count) } catch { throw .limitExceeded }
            simulatedJournal = simulatedJournal.filter { $0 != repoint.current } + [repoint.applied]
            simulatedRows = simulatedRows.map { ProtectionRouteMatcher.observe(current, in: [$0]) == .matching ? expectedRow(target) : $0 }
        }
        var view = RouteSlicePlan.OwnershipView(
            tunnelRoutes: routes,
            protections: retained.map { .init(holder: $0.holder, record: settled($0.record), references: $0.references) })
        for install in installs {
            var record = install.record
            record.phase = .applied
            simulatedJournal.append(record)
            if let request = record.request { simulatedRows.append(expectedRow(request)) }
            view.protections.append(.init(holder: install.holder, record: record, references: install.references))
        }
        var takeovers: [LeaseTakeover] = []
        guard pending.isEmpty else {
            takeovers = input.remaining.map { .init(leaseID: $0.leaseID, outcome: .deferred(.releaseCleanupPending), assumes: view) }
            return Plan(transfers: transfers, deletions: deletions, retained: retained, pending: pending, repoints: repoints,
                        installs: installs, takeovers: takeovers, ownership: view)
        }
        for lease in input.remaining {
            let owned = view.tunnelRoutes.filter { $0.owner == lease.leaseID }
            let before = owned.map(\.route)
            let planInput = RouteSlicePlan.Input(
                leaseID: lease.leaseID, metadata: lease.metadata, leftOutRoutes: lease.leftOutRoutes, addedRoutes: lease.addedRoutes,
                withheld: lease.withheld, tunnelIndex: lease.tunnelIndex,
                helperTunnelInterfaces: input.helperTunnelInterfaces, helperTunnelHosts: input.helperTunnelHosts,
                localNetworks: localNetworks, systemResolvers: resolvers, kernelRoutes: simulatedRows,
                journaledProtections: simulatedJournal,
                crossLease: .init(leases: leases, ownership: view, repointsEnabled: input.executesRepoints))
            let assumes = view
            let plan: RouteSlicePlan.Plan
            // Each re-plan is bounded like a connect plan, with its own budget.
            do {
                plan = try RouteSlicePlan.make(planInput, maximumTunnelRoutes: cap, operationLimit: operationLimit, helperRouteLimit: .skip)
            } catch {
                takeovers.append(.init(leaseID: lease.leaseID, outcome: .refused(.plan(error)), assumes: assumes))
                continue
            }
            let planned = Set(plan.tunnelRoutes)
            let missing = owned.filter { !$0.dnsServer && !planned.contains($0.route) }.map(\.route.prefix)
            guard missing.isEmpty else {
                takeovers.append(.init(leaseID: lease.leaseID, outcome: .refused(.wouldRemove(missing)), assumes: assumes))
                continue
            }
            let existing = Set(before)
            let additions = plan.tunnelRoutes.filter { !existing.contains($0) }
            let cross = plan.crossLease
            if additions.isEmpty && (cross?.newProtections.isEmpty ?? true) && (cross?.repoints.isEmpty ?? true) {
                takeovers.append(.init(leaseID: lease.leaseID, outcome: .unchanged(plan), assumes: assumes))
                continue
            }
            takeovers.append(.init(leaseID: lease.leaseID, outcome: .added(.init(additions: additions, plan: plan)), assumes: assumes))
            // Apply the takeover to the simulated table.
            view.tunnelRoutes += additions.map { .init(owner: lease.leaseID, route: $0) }
            simulatedRows += additions.map(expectedRow)
            for shared in cross?.sharedProtections ?? [] {
                if let index = view.protections.firstIndex(where: { $0.record == shared.record }) {
                    view.protections[index] = .init(holder: shared.holder, record: shared.record, references: shared.references)
                }
            }
            for repoint in cross?.repoints ?? [] {
                var target = repoint.target
                target.phase = .applied
                if let index = view.protections.firstIndex(where: { $0.record == repoint.current }) {
                    view.protections[index] = .init(holder: repoint.holder, record: target, references: repoint.references)
                    simulatedJournal.append(target)
                }
            }
            for protection in cross?.newProtections ?? [] {
                var record = protection.record
                record.phase = .applied
                simulatedJournal.append(record)
                if let request = record.request { simulatedRows.append(expectedRow(request)) }
                view.protections.append(.init(holder: protection.holder, record: record, references: protection.references))
            }
        }
        return Plan(transfers: transfers, deletions: deletions, retained: retained, pending: pending, repoints: repoints,
                    installs: installs, takeovers: takeovers, ownership: view)
    }

    /// The row the kernel shows for a helper write, as the matchers expect it.
    static func expectedRow(_ request: RouteRequest) -> KernelRoute {
        let gateway: KernelRoute.Gateway
        switch request.gateway {
        case .link(let index): gateway = .link(index: index)
        case .address(let address, let scope): gateway = .address(address, scope: scope)
        }
        return KernelRoute(prefix: request.prefix, gateway: gateway, interfaceIndex: request.interfaceIndex,
                           flags: ProtectionRouteMatcher.expectedFlags(request))
    }
}
