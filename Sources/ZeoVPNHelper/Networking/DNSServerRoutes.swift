import Darwin
import VPNCore

/// The tunnel host routes an attempt's guarded DNS servers need. A server's
/// `/31` loopback guard is more specific than the pushed route that carries
/// the server, so without its own host route the guard would take the
/// healthy path too. Runs inside the network section, before any guard.
///
/// Like every tunnel route they are not journaled: closing the interface
/// removes them.
enum DNSServerRoutes {
    enum Outcome: Equatable, Sendable {
        /// Every route is installed, reads back exactly and is selected.
        case ready
        /// Refused by `proceed`; nothing of this call remains.
        case interrupted
        /// A key was held, or a write or check failed; nothing of this call remains.
        case failed
        /// As the two above, but the routes named may still be there.
        case unresolved([RouteRequest])
    }

    /// Adds each route and verifies it, then that every server's unscoped
    /// lookup selects the tunnel. `heldKeys` are the exact keys the ownership
    /// table and the journal name for any lease: such a key, or any row
    /// already at one, is never adopted, replaced or deleted. `proceed` is
    /// asked right before each write.
    static func install(_ routes: [RouteRequest], servers: [IPAddressLiteral], tunnelIndex: UInt32, heldKeys: Set<IPPrefix>,
                        table: any RouteTable, proceed: () -> Bool) -> Outcome {
        var written: [RouteRequest] = []
        // An add whose error leaves open whether it wrote. A row at its key,
        // even an exact match, is not provably ours: never deleted, only
        // proven absent or named as left.
        var uncertain: RouteRequest?
        func undo(_ outcome: Outcome) -> Outcome {
            var left: [RouteRequest] = []
            if let uncertain, !isAbsent(uncertain, table: table) { left.append(uncertain) }
            left += remove(written, table: table)
            return left.isEmpty ? outcome : .unresolved(left)
        }
        for route in routes {
            guard !heldKeys.contains(route.prefix), let rows = try? table.routes(of: route.prefix.address.family),
                  observe(route, in: rows) == .absent else { return undo(.failed) }
            guard proceed() else { return undo(.interrupted) }
            do {
                try table.add(route)
                written.append(route)
            } catch RouteTableError.exists {
                // An add never replaces: the row is someone else's.
                return undo(.failed)
            } catch {
                uncertain = route
                return undo(.failed)
            }
            guard let after = try? table.routes(of: route.prefix.address.family), observe(route, in: after) == .matching else {
                return undo(.failed)
            }
        }
        guard servers.allSatisfy({ selectsTunnel($0, tunnelIndex: tunnelIndex, table: table) }) else { return undo(.failed) }
        return .ready
    }

    /// Whether every route still reads back exactly and every server's
    /// unscoped lookup still selects the tunnel, the guards included.
    static func stand(_ routes: [RouteRequest], servers: [IPAddressLiteral], tunnelIndex: UInt32, table: any RouteTable) -> Bool {
        routes.allSatisfy { route in
            (try? table.routes(of: route.prefix.address.family)).map { observe(route, in: $0) } == .matching
        } && servers.allSatisfy { selectsTunnel($0, tunnelIndex: tunnelIndex, table: table) }
    }

    /// Removes the routes, newest first, each only while its row matches
    /// exactly. Returns the ones a fresh dump does not prove absent.
    static func remove(_ routes: [RouteRequest], table: any RouteTable) -> [RouteRequest] {
        routes.reversed().filter { route in
            func seen() -> ProtectionRouteObservation? {
                (try? table.routes(of: route.prefix.address.family)).map { observe(route, in: $0) }
            }
            switch seen() {
            case .absent?: return false
            case .matching?: break
            case .foreign?, nil: return true
            }
            try? table.delete(route)
            return seen() != .absent
        }
    }

    static func selectsTunnel(_ server: IPAddressLiteral, tunnelIndex: UInt32, table: any RouteTable) -> Bool {
        guard let prefix = IPPrefix(rawValue: "\(server.rawValue)/\(server.bitWidth)"),
              let route = try? table.get(prefix, scope: nil) else { return false }
        return route.interfaceIndex == tunnelIndex
    }

    private static func isAbsent(_ route: RouteRequest, table: any RouteTable) -> Bool {
        (try? table.routes(of: route.prefix.address.family)).map { observe(route, in: $0) } == .absent
    }

    /// The exact key, ignoring host rows the kernel cloned from this tunnel's
    /// own network route. That an add replaces such a row is not measured
    /// yet; if it does not, the add reports `exists` and DNS is not started.
    private static func observe(_ route: RouteRequest, in rows: [KernelRoute]) -> ProtectionRouteObservation {
        ProtectionRouteMatcher.observeTunnelRoute(route, in: rows.filter {
            !($0.prefix == route.prefix && $0.interfaceIndex == route.interfaceIndex && $0.flags & UInt32(RTF_WASCLONED) != 0)
        })
    }
}
