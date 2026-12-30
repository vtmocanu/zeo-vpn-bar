import Darwin
import PrivilegedIPC
import VPNCore

/// A local network that appeared after a VPN connected and holds one of the
/// VPN's routes: the tunnel route wins, so the local devices cannot be
/// reached. The helper takes exactly that route out and keeps the VPN up.
/// A route that holds a smaller local network stays: the system's own, more
/// specific route wins there.
enum LocalNetworkCollision {
    /// The routes a plan made now would skip as `localNetwork`.
    static func colliding(_ routes: [NetworkOwnershipRoute], localNetworks: [IPPrefix]) -> [NetworkOwnershipRoute] {
        routes.filter { owned in localNetworks.contains { $0.contains(owned.route.prefix) } }
    }

    /// Whether published DNS needs the route: for a server, or for the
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

    /// One host inside the range, not its network address when it has another.
    private static func sample(of prefix: IPPrefix) -> IPPrefix? {
        var bytes = prefix.address.bytes
        if prefix.length < prefix.address.bitWidth, let last = bytes.indices.last { bytes[last] |= 1 }
        return try? RoutePrefixArithmetic.prefix(bytes: bytes, length: Int(prefix.address.bitWidth), family: prefix.address.family)
    }
}

typealias NetworkOwnershipRoute = RouteSlicePlan.OwnedTunnelRoute

extension NetworkOwnership.Table {
    /// Takes out the attempt's routes that a local network holds now, and
    /// says for every such range whether the local network has it back. Nil
    /// when the local networks cannot be read and no delete is open: nothing
    /// is touched then.
    ///
    /// The first look at a collision only reads; the next one deletes when
    /// it finds the same network on the same interface. That is a delay, not
    /// a proof that nothing takes the key meanwhile (`withdraw`).
    /// A route taken out is not added again in this attempt, also when
    /// another VPN goes and leaves its routes. One that published DNS needs
    /// is not touched before that DNS is proven gone.
    /// `deletes` false only looks, and keeps the delay before a delete.
    mutating func settleLocalNetworks(leaseID: LeaseID, attemptID: AttemptID, publishedDNS: Bool, localNetworks: [LocalNetwork]?,
                                      deletes: Bool = true, table: any RouteTable) -> LocalNetworkSettlement? {
        guard let lease = lease(leaseID), lease.attemptID == attemptID, localNetworks != nil || !lease.withdrawing.isEmpty else { return nil }
        var settlement = LocalNetworkSettlement()
        let owned = view.tunnelRoutes.filter { $0.owner == leaseID }
        let colliding = LocalNetworkCollision.colliding(owned, localNetworks: (localNetworks ?? []).map(\.prefix))
        let sighted = Dictionary(uniqueKeysWithValues: colliding.map { owned in
            (owned.route, Set((localNetworks ?? []).filter { $0.prefix.contains(owned.route.prefix) }))
        })
        for route in owned {
            let open = lease.withdrawing.contains(route.route), collides = colliding.contains(route)
            guard open || collides else { continue }
            let again = deletes && lease.sighted[route.route]?.isDisjoint(with: sighted[route.route] ?? []) == false
            let needed = publishedDNS && LocalNetworkCollision.carriesDNS(route, servers: lease.metadata.dnsServers)
            guard open || (again && !needed) else {
                // Only a look. The system may have replaced the route itself.
                if LocalNetworkCollision.observe(route.route, table: table) == .gone {
                    withhold(route.route, of: leaseID)
                    settlement.withdrawn.append(route.route)
                    if needed { settlement.waitsForDNS = true }
                } else {
                    settlement.ranges[route.route.prefix] = false
                    if again { settlement.waitsForDNS = true }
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
                if collides { settlement.ranges[route.route.prefix] = false }
            case .unknown:
                setWithdrawing(route.route, true, of: leaseID)
                settlement.ranges[route.route.prefix] = false
                settlement.open.insert(route.route)
            }
        }
        if localNetworks != nil { setSighted(sighted, of: leaseID) }
        for prefix in self.lease(leaseID)?.withheld ?? [] {
            settlement.ranges[prefix] = localNetworks.map { LocalNetworkCollision.isLocal(prefix, localNetworks: $0, table: table) } ?? false
        }
        return settlement
    }
}

/// What one look at the local networks did for one attempt.
struct LocalNetworkSettlement: Equatable, Sendable {
    /// Routes proven off the tunnel by this look.
    var withdrawn: [RouteRequest] = []
    /// Every range a local network took from the attempt so far, or should
    /// have; false while route selection does not prove it local.
    var ranges: [IPPrefix: Bool] = [:]
    /// Routes whose delete no read has proven yet.
    var open: Set<RouteRequest> = []
    /// A route has to go that the attempt's published DNS still needs.
    var waitsForDNS = false

    /// The attempt's other routes are judged as always, so a proven loss
    /// stays one. An open delete may be the helper's own doing: it makes the
    /// check unreadable at most, and a second one in a row ends the attempt.
    func standing(_ owned: [RouteRequest], leftOut: LeftOutRoutes, table: any RouteTable) -> RouteStanding {
        let standing = RouteStanding.check(owned.filter { !open.contains($0) }, leftOut: leftOut, table: table)
        return standing == .standing && !open.isEmpty ? .unreadable : standing
    }
}
