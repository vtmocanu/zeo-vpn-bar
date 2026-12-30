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
    case unreadable

    /// `routes` are the lease's tunnel routes without its DNS server routes:
    /// losing one of those withdraws DNS and keeps the tunnel. A family that
    /// cannot be read never hides a loss proven in the other one.
    static func check(_ routes: [RouteRequest], table: any RouteTable) -> RouteStanding {
        var result = RouteStanding.standing
        for (family, owned) in Dictionary(grouping: routes, by: { $0.prefix.address.family }) {
            guard let rows = try? table.routes(of: family) else {
                result = .unreadable
                continue
            }
            guard owned.allSatisfy({ ProtectionRouteMatcher.observeTunnelRoute($0, in: rows) == .matching }) else { return .lost }
        }
        return result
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
