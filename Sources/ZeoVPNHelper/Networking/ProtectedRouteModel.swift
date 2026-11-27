import PrivilegedIPC
import VPNCore

/// Pure, provisional protection requests over immutable supplied values. Nothing
/// here reads the kernel, proves ownership, or authorizes an OS operation.
enum ProtectedRouteModel {
    enum Failure: Error, Equatable {
        case invalidLimit, inputLimitExceeded, operationLimitExceeded, invalidSnapshot
    }

    enum NextHop: Equatable, Sendable {
        case address(IPAddressLiteral), link, interface
    }

    /// The trusted caller classifies reject/blackhole/down rows; interface
    /// indices and next-hop literals alone cannot establish forwarding safety.
    enum State: Equatable, Sendable {
        case forwarding, reject, blackhole, down
    }

    enum LookupScope: Equatable, Sendable {
        case unscoped, interface(UInt32)
    }

    struct Route: Equatable, Sendable {
        let id: UInt64
        let prefix: IPPrefix
        let nextHop: NextHop
        let interfaceIndex: UInt32?
        let scope: UInt32?
        /// Carried through for a future adapter, not used to rank/select rows.
        let onLink: Bool
        let state: State
        let hasProtocolMarker: Bool

        init(id: UInt64, prefix: IPPrefix, nextHop: NextHop, interfaceIndex: UInt32?,
             scope: UInt32? = nil, onLink: Bool = false, state: State = .forwarding,
             hasProtocolMarker: Bool = false) {
            self.id = id
            self.prefix = prefix
            self.nextHop = nextHop
            self.interfaceIndex = interfaceIndex
            self.scope = scope
            self.onLink = onLink
            self.state = state
            self.hasProtocolMarker = hasProtocolMarker
        }
    }

    struct Gateway: Equatable, Sendable {
        let leaseID: LeaseID
        let address: IPAddressLiteral
    }

    struct Snapshot: Sendable {
        let routes: [Route]
        /// Supplied by a trusted caller from ownership evidence, never markers.
        let helperOwnedRouteIDs: Set<UInt64>
        /// Must include every helper tunnel, including retained/stale ones.
        /// Completeness is a trusted-caller invariant: omitted helper interfaces
        /// cannot be distinguished here from a legitimate foreign VPN tunnel.
        let helperTunnelInterfaces: Set<UInt32>
        let gateways: [Gateway]
        let systemResolvers: [IPAddressLiteral]
    }

    struct Candidate: Equatable, Sendable {
        let leaseID: LeaseID
        let prefix: IPPrefix
    }

    struct Protection: Equatable, Sendable {
        let address: IPAddressLiteral
        let underlying: Route
        /// A foreign host route is reused, never acquired or mutated. Host length
        /// implies foreign only because owned/helper-interface rows were removed.
        let reusesForeignHost: Bool
        /// Gateway owners, plus surviving covering leases for system resolvers.
        /// A still-live gateway owner may have no selected policy in plan.leases
        /// (its request may be pending, failed, or absent from this calculation).
        let references: [LeaseID]
    }

    struct Result: Equatable, Sendable {
        let routes: [Candidate]
        /// Every omitted candidate is unprotectable. Input order is retained.
        let unprotectable: [Candidate]
        let protections: [Protection]
        /// Installed routes (never filtered) that cover a target no
        /// protection can be installed for, in input order. Empty when no
        /// installed routes were supplied.
        var unprotectedInstalled: [Candidate] = []
        /// Targets an installed route still covers although no protection
        /// can be selected for them (no usable or an ambiguous underlying
        /// route, a resolver beyond the eighth slot, or a blocked key). Need
        /// is decided by coverage, so a caller keeps an existing record for
        /// these rather than deleting it. Surviving candidates never cover one.
        var unresolvedCovered: [UnresolvedTarget] = []
    }

    struct UnresolvedTarget: Equatable, Sendable {
        let address: IPAddressLiteral
        let references: [LeaseID]
    }

    struct OperationBudget {
        private(set) var remaining: Int

        init(limit: Int) throws {
            guard limit >= 0 else { throw Failure.invalidLimit }
            remaining = limit
        }

        mutating func consume(_ count: Int = 1) throws {
            guard count >= 0, count <= remaining else { throw Failure.operationLimitExceeded }
            remaining -= count
        }
    }

    /// Input limit charges all raw rows/set members before deriving arrays or
    /// maps. Operations charge route validation/filtering, every lookup scan and
    /// coverage/reference comparison. Neither limit is a prefix-work budget.
    /// Equal-best rows are conservatively ambiguous, even when next hops agree.
    /// Scope selection is exact and provisional, not a kernel lookup emulator.
    static func evaluate(
        _ candidates: [Candidate], snapshot: Snapshot, inputLimit: Int,
        operationLimit: Int, scope: LookupScope = .unscoped
    ) throws -> Result {
        var budget = try OperationBudget(limit: operationLimit)
        return try evaluate(candidates, snapshot: snapshot, inputLimit: inputLimit, budget: &budget, scope: scope)
    }

    /// `installed` are routes other leases already hold: they always cover
    /// their targets (so a protection they need is still emitted) and are
    /// never filtered; one covering a target that cannot be protected is
    /// listed in `unprotectedInstalled`. An installed exact host route for a
    /// target occupies the protection's key, so that target is treated as
    /// unprotectable for every candidate. With no installed routes the
    /// result and the operation cost equal the plain evaluation.
    static func evaluate(
        _ candidates: [Candidate], installed: [Candidate] = [], snapshot: Snapshot, inputLimit: Int,
        budget: inout OperationBudget, scope: LookupScope = .unscoped
    ) throws -> Result {
        guard inputLimit >= 0 else { throw Failure.invalidLimit }
        var remaining = inputLimit
        for count in [candidates.count, installed.count, snapshot.routes.count, snapshot.helperOwnedRouteIDs.count,
                      snapshot.helperTunnelInterfaces.count, snapshot.gateways.count, snapshot.systemResolvers.count] {
            guard count <= remaining else { throw Failure.inputLimitExceeded }
            remaining -= count
        }
        if case .interface(0) = scope { throw Failure.invalidSnapshot }
        guard !snapshot.helperTunnelInterfaces.contains(0) else { throw Failure.invalidSnapshot }
        var routeIDs: Set<UInt64> = []
        var underlying: [Route] = []
        for route in snapshot.routes {
            try budget.consume()
            guard routeIDs.insert(route.id).inserted else { throw Failure.invalidSnapshot }
            guard !snapshot.helperOwnedRouteIDs.contains(route.id),
                  !snapshot.helperTunnelInterfaces.contains(route.interfaceIndex ?? 0)
            else { continue }
            switch scope {
            case .unscoped where route.scope == nil: underlying.append(route)
            case .interface(let index) where route.scope == index: underlying.append(route)
            default: break
            }
        }
        var targets: [Target] = []
        var indices: [IPAddressLiteral: Int] = [:]
        for gateway in snapshot.gateways {
            try budget.consume()
            let index = target(gateway.address, in: &targets, indices: &indices)
            try budget.consume(targets[index].gatewayOwners.count)
            if !targets[index].gatewayOwners.contains(gateway.leaseID) {
                targets[index].gatewayOwners.append(gateway.leaseID)
            }
        }
        for (position, resolver) in snapshot.systemResolvers.enumerated() {
            try budget.consume()
            let index = target(resolver, in: &targets, indices: &indices)
            // A duplicate cannot revoke an earlier resolver slot. Being known
            // only as a gateway does not grant an earlier resolver slot.
            if !targets[index].isResolver { targets[index].beyondResolverLimit = position >= 8 }
            targets[index].isResolver = true
        }
        var resolved: [Route?] = []
        for target in targets {
            resolved.append(target.beyondResolverLimit ? nil : try lookup(target.address, routes: underlying, budget: &budget))
        }
        // An installed exact host route holds the key a protection needs.
        for route in installed where route.prefix.length == route.prefix.address.bitWidth {
            for (index, target) in targets.enumerated() {
                try budget.consume()
                if route.prefix.address == target.address { resolved[index] = nil }
            }
        }
        var survivors: [Candidate] = []
        var skipped: [Candidate] = []
        for candidate in candidates {
            var protectable = true
            for (index, target) in targets.enumerated() {
                try budget.consume()
                if RoutePrefixArithmetic.contains(candidate.prefix, address: target.address),
                   target.beyondResolverLimit || resolved[index] == nil
                    || candidate.prefix.length == target.address.bitWidth {
                    protectable = false
                }
            }
            if protectable { survivors.append(candidate) }
            else { skipped.append(candidate) }
        }
        var unprotectedInstalled: [Candidate] = []
        for route in installed {
            for (index, target) in targets.enumerated() {
                try budget.consume()
                if RoutePrefixArithmetic.contains(route.prefix, address: target.address),
                   target.beyondResolverLimit || resolved[index] == nil {
                    unprotectedInstalled.append(route)
                    break
                }
            }
        }
        var protections: [Protection] = []
        var unresolvedCovered: [UnresolvedTarget] = []
        for (index, target) in targets.enumerated() {
            var covered = false
            var references = target.gatewayOwners
            for candidate in installed + survivors {
                try budget.consume()
                if RoutePrefixArithmetic.contains(candidate.prefix, address: target.address) {
                    covered = true
                    if target.isResolver {
                        try budget.consume(references.count)
                        if !references.contains(candidate.leaseID) { references.append(candidate.leaseID) }
                    }
                }
            }
            if covered, let route = resolved[index] {
                protections.append(Protection(address: target.address, underlying: route,
                    reusesForeignHost: route.prefix.length == target.address.bitWidth, references: references))
            } else if covered {
                unresolvedCovered.append(UnresolvedTarget(address: target.address, references: references))
            }
        }
        return Result(routes: survivors, unprotectable: skipped, protections: protections,
                      unprotectedInstalled: unprotectedInstalled, unresolvedCovered: unresolvedCovered)
    }

    private struct Target {
        let address: IPAddressLiteral
        var gatewayOwners: [LeaseID] = []
        var isResolver = false
        var beyondResolverLimit = false
    }

    private static func target(_ address: IPAddressLiteral, in targets: inout [Target], indices: inout [IPAddressLiteral: Int]) -> Int {
        if let index = indices[address] { return index }
        let index = targets.count
        indices[address] = index
        targets.append(Target(address: address))
        return index
    }

    /// Shared forwarding test for S1's filtered underlying table and composition's
    /// selected foreign default. Callers remove owned/helper/scoped rows first;
    /// this function does not establish ownership. LPM precedes usability checks.
    static func lookup(_ address: IPAddressLiteral, routes: [Route], budget: inout OperationBudget) throws -> Route? {
        var best: Route?
        var ambiguous = false
        for route in routes {
            try budget.consume()
            guard RoutePrefixArithmetic.contains(route.prefix, address: address) else { continue }
            if best == nil || route.prefix.length > best!.prefix.length {
                best = route
                ambiguous = false
            } else if route.prefix.length == best!.prefix.length {
                ambiguous = true
            }
        }
        guard !ambiguous, let best, best.state == .forwarding,
              let index = best.interfaceIndex, index > 0,
              best.scope == nil || best.scope == index
        else { return nil }
        if case .address(let gateway) = best.nextHop {
            guard gateway.family == address.family, gateway.bytes.contains(where: { $0 != 0 }),
                  gateway.bytes[0] != 0xFF,
                  !(gateway.family == .ipv4 && (224...255).contains(gateway.bytes[0]))
            else { return nil }
        }
        return best
    }
}
