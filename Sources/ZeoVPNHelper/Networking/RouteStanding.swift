import PrivilegedIPC
import VPNCore

/// Whether a connected attempt's own split routes still stand. Another
/// program can remove them while the tunnel stays up (the system's
/// configuration daemon does when it restarts), and the VPN must not look
/// connected then. Reads only; the caller ends the attempt.
enum RouteStanding: Equatable, Sendable {
    case standing
    /// A complete read proved a route absent or not the attempt's own.
    case lost
    /// A complete read showed a range the user leaves out on the tunnel.
    case leftOutRouted
    /// The table could not be read, or it does not prove that the way to
    /// this Mac's router stays outside the tunnel. The local network's own
    /// route can be missing for a moment while networks change, so one such
    /// look ends nothing (`claimEnd(after:)`).
    case unreadable

    /// `routes` are the lease's tunnel routes without its DNS server routes:
    /// losing one of those withdraws DNS and keeps the tunnel. A family that
    /// cannot be read never hides a loss proven in the other one.
    /// `tunnels` are the helper's; their rows never prove the router's way.
    static func check(_ routes: [RouteRequest], tunnels: Set<UInt32> = [], table: any RouteTable) -> RouteStanding {
        var result = RouteStanding.standing
        for (family, owned) in Dictionary(grouping: routes, by: { $0.prefix.address.family }) {
            guard let rows = try? table.routes(of: family) else {
                result = .unreadable
                continue
            }
            guard owned.allSatisfy({ ProtectionRouteMatcher.observeTunnelRoute($0, in: rows) == .matching }) else { return .lost }
            let own = tunnels.union(owned.map(\.interfaceIndex))
            let physical = KernelRouteSnapshot.routes(rows.filter { !own.contains($0.interfaceIndex) })
            if !RouteSlicePlan.routerCapturing(owned.map(\.prefix), rows: physical).isEmpty { result = .unreadable }
        }
        return result
    }

    /// Both checks of a connected attempt: a proven failure of either one is
    /// never hidden by an unreadable other one.
    static func check(_ routes: [RouteRequest], leftOut: LeftOutRoutes, tunnels: Set<UInt32> = [], table: any RouteTable) -> RouteStanding {
        let own = check(routes, tunnels: tunnels, table: table)
        guard own != .lost else { return own }
        let ranges = leftOut.check(table: table)
        return ranges == .standing ? own : ranges
    }
}

extension NetworkOwnership.Table {
    /// The split routes the attempt owns now, takeovers included; nil when
    /// it is not the lease's connected attempt.
    func splitRoutes(leaseID: LeaseID, attemptID: AttemptID) -> [RouteRequest]? {
        guard lease(leaseID)?.attemptID == attemptID else { return nil }
        return view.tunnelRoutes.filter { $0.owner == leaseID && !$0.dnsServer }.map(\.route)
    }
}
