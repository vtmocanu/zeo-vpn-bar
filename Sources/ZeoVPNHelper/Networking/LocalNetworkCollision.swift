import Darwin
import PrivilegedIPC
import VPNCore

/// A local network that appeared after a VPN connected and holds one of the
/// VPN's routes: the tunnel route wins, so the local devices cannot be
/// reached. The helper takes exactly that route out, keeps the VPN up, and
/// puts the route back when the network is gone.
/// A route that holds a smaller local network stays: the system's own, more
/// specific route wins there.
enum LocalNetworkCollision {
    /// The routes a plan made now would skip as `localNetwork`.
    static func colliding(_ routes: [NetworkOwnershipRoute], localNetworks: [IPPrefix]) -> [NetworkOwnershipRoute] {
        routes.filter { owned in localNetworks.contains { $0.contains(owned.route.prefix) } }
    }

    /// Which local networks may take a range from a VPN: private
    /// ones of an ordinary size. A network chooses its own addresses, so a
    /// hostile one could otherwise claim any range of the VPN, or all of
    /// them at once. The IPv4 limit still holds the usual home and office
    /// networks; an IPv6 network is a /64.
    static func isOrdinary(_ prefix: IPPrefix) -> Bool {
        let bytes = prefix.address.bytes
        guard prefix.address.family == .ipv4 else { return prefix.length >= 64 && bytes[0] & 0xfe == 0xfc }
        return prefix.length >= 16
            && (bytes[0] == 10 || (bytes[0] == 172 && bytes[1] & 0xf0 == 16) || (bytes[0] == 192 && bytes[1] == 168))
    }

    /// Whether the VPN's DNS needs the route: for a server, or for the
    /// address beside it that the server's guard also covers.
    static func carriesDNS(_ owned: NetworkOwnershipRoute, servers: [IPAddressLiteral]) -> Bool {
        owned.dnsServer || servers.contains { server in
            owned.route.prefix.contains(server) || neighbour(of: server).map(owned.route.prefix.contains) == true
        }
    }

    enum Withdrawal: Equatable, Sendable {
        /// Proven off the tunnel: deleted and read back, or already gone or
        /// replaced by another row, which is not touched.
        case gone
        /// Still there as the attempt's own.
        case kept
        /// Another row on the tunnel's interface has the key: not ours to
        /// delete, and not off the tunnel. The standing check decides.
        case foreign
        /// The table could not be read, before the delete or after it.
        case unknown
    }

    /// Takes one route out, only when the exact route is read right before.
    /// The kernel deletes by key, as in every release: a row that takes the
    /// key between that read and the delete would go with it. The caller
    /// waits for a second look, which leaves the system time for a network
    /// that just arrived; `isLocal` reports what is missing afterwards.
    static func withdraw(_ route: RouteRequest, table: any RouteTable) -> Withdrawal {
        let before = observe(route, table: table)
        guard before == .kept else { return before }
        // Judged by the read, not by the reply, which can be lost.
        try? table.delete(route)
        return observe(route, table: table)
    }

    /// Where the route stands, without a write.
    static func observe(_ route: RouteRequest, table: any RouteTable) -> Withdrawal {
        guard let rows = try? table.routes(of: route.prefix.address.family) else { return .unknown }
        if ProtectionRouteMatcher.observeTunnelRoute(route, in: rows) == .matching { return .kept }
        return rows.contains { $0.prefix == route.prefix && $0.interfaceIndex == route.interfaceIndex } ? .foreign : .gone
    }

    /// Whether route selection proves the range local again: the network's
    /// own on-link route is on the interface that has the address, one host
    /// of the range selects an on-link route there, and no protection route
    /// of the helper sends an address of the range to a router. No packet is
    /// sent. A range no local network holds any more needs nothing.
    static func isLocal(_ prefix: IPPrefix, localNetworks: [LocalNetwork], table: any RouteTable) -> Bool {
        let holders = localNetworks.filter { $0.prefix.contains(prefix) }
        guard !holders.isEmpty else { return true }
        guard let rows = try? table.routes(of: prefix.address.family), let sample = sample(of: prefix),
              let selected = try? table.get(sample, scope: nil), isOnLink(selected),
              !rows.contains(where: { !$0.isScoped && $0.hasProtocolMarker && prefix.contains($0.prefix) && !isOnLink($0) }) else { return false }
        return holders.contains { holder in
            selected.interfaceIndex == holder.interfaceIndex
                && rows.contains { !$0.isScoped && $0.prefix == holder.prefix && $0.interfaceIndex == holder.interfaceIndex && isOnLink($0) }
        }
    }

    private static func isOnLink(_ row: KernelRoute) -> Bool {
        if case .address = row.gateway { return false }
        return row.isUp && !row.isReject && !row.isBlackhole
    }

    /// The other address of the server's `/31` or `/127`.
    private static func neighbour(of server: IPAddressLiteral) -> IPAddressLiteral? {
        var bytes = server.bytes
        guard let last = bytes.indices.last else { return nil }
        bytes[last] ^= 1
        return try? RoutePrefixArithmetic.prefix(bytes: bytes, length: Int(server.bitWidth), family: server.family).address
    }

    /// Ranges of local networks that a wider tunnel route would capture now,
    /// because they have no route of their own yet: the withheld ones, and
    /// every attached network inside one of `routes`.
    static func exposed(withheld: Set<IPPrefix>, inside routes: Set<IPPrefix>, localNetworks: [LocalNetwork], table: any RouteTable) -> Set<IPPrefix> {
        let nested = localNetworks.map(\.prefix).filter { network in routes.contains { $0 != network && $0.contains(network) } }
        return withheld.union(nested).filter { !isLocal($0, localNetworks: localNetworks, table: table) }
    }

    /// One host inside the range, not its network address when it has another.
    private static func sample(of prefix: IPPrefix) -> IPPrefix? {
        var bytes = prefix.address.bytes
        if prefix.length < prefix.address.bitWidth, let last = bytes.indices.last { bytes[last] |= 1 }
        return try? RoutePrefixArithmetic.prefix(bytes: bytes, length: Int(prefix.address.bitWidth), family: prefix.address.family)
    }
}

typealias NetworkOwnershipRoute = RouteSlicePlan.OwnedTunnelRoute

extension NetworkOwnership.Table {
    /// Takes out the attempt's routes that an ordinary local network holds
    /// now, and says for every range a local network concerns where it is.
    /// Nil when the local networks cannot be read and no delete is open:
    /// nothing is touched then.
    ///
    /// The first look at a collision only reads; the next one deletes when
    /// it finds the same network on the same interface. That is a delay, not
    /// a proof that nothing takes the key meanwhile (`withdraw`).
    /// The VPN keeps a route that its DNS servers need, and one that only
    /// another kind of network holds (`yields`): the collision is reported.
    /// `deletes` false only looks, and keeps the delay before a delete.
    mutating func settleLocalNetworks(leaseID: LeaseID, attemptID: AttemptID, localNetworks: [LocalNetwork]?,
                                      yields: (IPPrefix) -> Bool = LocalNetworkCollision.isOrdinary,
                                      deletes: Bool = true, table: any RouteTable) -> LocalNetworkSettlement? {
        guard let lease = lease(leaseID), lease.attemptID == attemptID else { return nil }
        // An unread look between two others: they are not in a row.
        if localNetworks == nil { setLooked(sighted: [:], vacated: [], of: leaseID) }
        guard localNetworks != nil || !lease.withdrawing.isEmpty else { return nil }
        var settlement = LocalNetworkSettlement()
        let owned = view.tunnelRoutes.filter { $0.owner == leaseID }, networks = localNetworks ?? []
        let ordinary = networks.filter { yields($0.prefix) }
        let colliding = LocalNetworkCollision.colliding(owned, localNetworks: ordinary.map(\.prefix))
            .filter { !LocalNetworkCollision.carriesDNS($0, servers: lease.metadata.dnsServers) }
        for route in LocalNetworkCollision.colliding(owned, localNetworks: networks.map(\.prefix)) where !colliding.contains(route) {
            settlement.ranges[route.route.prefix] = .kept
        }
        let sighted = Dictionary(uniqueKeysWithValues: colliding.map { owned in
            (owned.route, Set(ordinary.filter { $0.prefix.contains(owned.route.prefix) }))
        })
        for route in owned {
            let open = lease.withdrawing.contains(route.route), collides = colliding.contains(route)
            guard open || collides else { continue }
            let again = deletes && lease.sighted[route.route]?.isDisjoint(with: sighted[route.route] ?? []) == false
            guard open || again else {
                // Only a look. The system may have replaced the route itself.
                if LocalNetworkCollision.observe(route.route, table: table) == .gone {
                    withhold(route.route, of: leaseID)
                    settlement.withdrawn.append(route.route)
                } else {
                    settlement.ranges[route.route.prefix] = .unreachable
                }
                continue
            }
            // An open delete whose local network is gone is only looked at.
            let result = collides && deletes ? LocalNetworkCollision.withdraw(route.route, table: table) : LocalNetworkCollision.observe(route.route, table: table)
            switch result {
            case .gone:
                withhold(route.route, of: leaseID)
                settlement.withdrawn.append(route.route)
            case .kept, .foreign:
                setWithdrawing(route.route, false, of: leaseID)
                if collides { settlement.ranges[route.route.prefix] = .unreachable }
            case .unknown:
                setWithdrawing(route.route, true, of: leaseID)
                settlement.ranges[route.route.prefix] = .unreachable
                settlement.open.insert(route.route)
            }
        }
        let withheld = self.lease(leaseID)?.withheld ?? []
        guard let localNetworks else {
            for prefix in withheld { settlement.ranges[prefix] = .unreachable }
            return settlement
        }
        // A range no ordinary local network holds goes back at the second such look,
        // but not a wider one around a local network without its own route.
        var vacated: Set<IPPrefix> = []
        let held = withheld.filter { prefix in ordinary.contains { $0.prefix.contains(prefix) } }
        let exposed = LocalNetworkCollision.exposed(withheld: held, inside: withheld, localNetworks: localNetworks, table: table)
        for prefix in withheld {
            if held.contains(prefix) {
                settlement.ranges[prefix] = exposed.contains(prefix) ? .unreachable : .local
            } else if exposed.contains(where: prefix.contains) {
                settlement.ranges[prefix] = .local
            } else {
                settlement.ranges[prefix] = .notRestored
                vacated.insert(prefix)
            }
        }
        if deletes { settlement.restorable = vacated.intersection(lease.vacated) }
        setLooked(sighted: sighted, vacated: vacated, of: leaseID)
        return settlement
    }

    /// Plans the attempt again with ranges no local network holds any more,
    /// and adds what that plan allows, as a takeover does: with a fresh read
    /// of the local networks, the prerequisites, and every route read back.
    /// A range that did not come back stays withheld and is tried again: the
    /// system's own row can outlive its network. One that another VPN has now
    /// is left to the takeover at that VPN's release. Nil when there is
    /// nothing to report. `unproven`: a write whose result is not known.
    mutating func restore(_ prefixes: Set<IPPrefix>, leaseID: LeaseID, attemptID: AttemptID,
                          facts: NetworkOwnership.ReleaseFacts) -> (report: NetworkOwnership.TakeoverReport, unproven: Bool)? {
        guard !prefixes.isEmpty, lease(leaseID)?.attemptID == attemptID else { return nil }
        setWithheld(prefixes, false, of: leaseID)
        guard let current = lease(leaseID), let applied = replanAndApply(current, facts: facts) else {
            setWithheld(prefixes, true, of: leaseID)
            return nil
        }
        let added = Set(applied.report.added.map(\.prefix))
        let skipped = applied.report.failed ? [] : applied.report.plan?.crossLease?.skipped ?? []
        let taken = Set(skipped.filter { if case .ownedByOtherProfile = $0.reason { true } else { false } }.map(\.prefix))
        setWithheld(prefixes.subtracting(added).subtracting(taken), true, of: leaseID)
        if let affected = applied.unresolved { facts.ledger.markCleanupPending(leaseID: affected.leaseID, attemptID: affected.attemptID) }
        return (applied.report, applied.unresolved != nil || applied.report.leftOut != nil)
    }
}

/// Where a range is that a local network concerns.
enum LocalRange: Equatable, Sendable {
    /// Proven with the local network.
    case local
    /// Taken by a local network, or about to be, but not proven reachable.
    case unreachable
    /// A local network has it too, but the VPN keeps its route.
    case kept
    /// The local network is gone, the VPN's route is not back yet.
    case notRestored

    var skipReason: EngineNetworkReport.SkipReason {
        switch self {
        case .local: .localNetwork
        case .unreachable: .localNetworkUnreachable
        case .kept: .localNetworkKept
        case .notRestored: .localNetworkGone
        }
    }
}

/// What one look at the local networks did for one attempt.
struct LocalNetworkSettlement: Equatable, Sendable {
    /// Routes proven off the tunnel by this look.
    var withdrawn: [RouteRequest] = []
    var ranges: [IPPrefix: LocalRange] = [:]
    /// Routes whose delete no read has proven yet.
    var open: Set<RouteRequest> = []
    /// Withheld ranges that two looks in a row found without a local network.
    var restorable: Set<IPPrefix> = []

    /// The attempt's other routes are judged as always, so a proven loss
    /// stays one. An open delete may be the helper's own doing: it makes the
    /// check unreadable at most, and a second one in a row ends the attempt.
    func standing(_ owned: [RouteRequest], leftOut: LeftOutRoutes, tunnels: Set<UInt32>, table: any RouteTable) -> RouteStanding {
        let standing = RouteStanding.check(owned.filter { !open.contains($0) }, leftOut: leftOut, tunnels: tunnels, table: table)
        return standing == .standing && !open.isEmpty ? .unreadable : standing
    }
}
