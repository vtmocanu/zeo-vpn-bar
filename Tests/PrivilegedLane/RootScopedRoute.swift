#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport

enum ScopedRouteFailure: String, Error { case existing, changed, operation, identity }

/// One frozen documentation host route on a still-owned utun. No default,
/// subnet or unrelated interface route is accepted as this case's delta.
final class RootScopedRoute {
    let interface: String
    private let before: Set<String>
    private let index: UInt32
    private var needsRemoval = false
    init(interface: String, before: Set<String>) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        guard !before.contains(where: { Self.isTarget($0) }) else { throw ScopedRouteFailure.existing }
        self.interface = interface
        self.before = before
        index = if_nametoindex(interface)
        guard index != 0 else { throw ScopedRouteFailure.identity }
    }

    static func isTarget(_ row: String) -> Bool {
        let destination = row.split(separator: " ").first
        return destination == "198.51.100.77" || destination == "198.51.100.77/32"
    }

    /// A fixed name from a closed list; any other value is reported as "other".
    static func errnoName(_ code: Int32) -> String {
        let names: [Int32: String] = [
            EPERM: "EPERM", ESRCH: "ESRCH", EIO: "EIO", ENOENT: "ENOENT", EEXIST: "EEXIST", EINVAL: "EINVAL",
            ENOBUFS: "ENOBUFS", EAFNOSUPPORT: "EAFNOSUPPORT", EADDRNOTAVAIL: "EADDRNOTAVAIL",
            ENETUNREACH: "ENETUNREACH", EHOSTUNREACH: "EHOSTUNREACH", ENXIO: "ENXIO", ENODEV: "ENODEV",
            ETIMEDOUT: "ETIMEDOUT", EOPNOTSUPP: "EOPNOTSUPP", EACCES: "EACCES",
        ]
        return "errno-" + (names[code] ?? "other")
    }

    static func validDelta(before: Set<String>, after: Set<String>, interface: String) -> Bool {
        let before = LaneRoutes.withoutNeighbours(before), after = LaneRoutes.withoutNeighbours(after)
        let added = after.subtracting(before)
        return before.isSubset(of: after) && added.count == 1 && added.allSatisfy { row in
            let fields = row.split(separator: " ")
            return fields.count >= 4 && isTarget(row) && fields[2].contains("H") && fields[2].contains("I")
                && String(fields[3]) == interface
        }
    }

    func install() throws {
        guard !needsRemoval, if_nametoindex(interface) == index else { throw ScopedRouteFailure.identity }
        // A short write has an uncertain outcome; keep cleanup armed on EIO.
        needsRemoval = true
        if zeovpn_lane_documentation_route(interface, 1) != 0 {
            let code = errno
            if code != EIO { needsRemoval = false }
            report("scoped-route-install", "fail", Self.errnoName(code))
            throw ScopedRouteFailure.operation
        }
    }

    func remove() throws {
        guard needsRemoval else { return }
        guard if_nametoindex(interface) == index else { throw ScopedRouteFailure.identity }
        if zeovpn_lane_documentation_route(interface, 0) != 0 {
            let code = errno
            if code != ESRCH { report("scoped-route-remove", "fail", Self.errnoName(code)) }
            guard code == ESRCH,
                  try !LaneRoutes.capture(interface: interface).contains(where: {
                      let fields = $0.split(separator: " ")
                      return Self.isTarget($0) && fields.count >= 4 && String(fields[3]) == interface
                  }) else { throw ScopedRouteFailure.operation }
        }
        needsRemoval = false
    }

    /// Our own route is gone, whatever another program did to the table.
    func verifyRemoved() throws {
        guard !needsRemoval, try !LaneRoutes.capture(interface: interface).contains(where: Self.isTarget) else {
            throw ScopedRouteFailure.changed
        }
    }

    func verifyRestored() throws {
        guard !needsRemoval else { throw ScopedRouteFailure.changed }
        let after = try LaneRoutes.capture(interface: interface)
        guard LaneRoutes.withoutNeighbours(after) == LaneRoutes.withoutNeighbours(before) else {
            LaneRoutes.reportDelta(site: "scoped-route-restore", before: before, after: after, testInterface: interface)
            throw ScopedRouteFailure.changed
        }
        LaneRoutes.reportOwnAddressChange(site: "scoped-route-restore", before: before, after: after)
    }

    static func selfTest() throws {
        guard errnoName(EEXIST) == "errno-EEXIST", errnoName(9_999) == "errno-other" else { throw ScopedRouteFailure.changed }
        let baseline: Set<String> = ["default link#1 UG en0"]
        let valid = baseline.union(["198.51.100.77 link#42 UHIS utun256"])
        guard validDelta(before: baseline, after: valid, interface: "utun256") else { throw ScopedRouteFailure.changed }
        let neighbour: Set<String> = ["198.51.100.8 aa:bb:cc:dd:ee:ff HOST-CACHE-NEIGHBOUR en0"]
        guard validDelta(before: baseline.union(neighbour), after: valid, interface: "utun256"),
              validDelta(before: baseline, after: valid.union(neighbour), interface: "utun256") else { throw ScopedRouteFailure.changed }
        for invalid in [baseline, valid.union(["198.51.100.78 link#42 UHIS utun256"]),
                        Set(["198.51.100.77 link#42 UHIS utun256"]),
                        baseline.union(["198.51.100.77 link#42 UHS utun256"]),
                        baseline.union(["198.51.100.77 link#42 UHIS en0"]),
                        baseline.union(["198.51.100/24 link#42 UIS utun256"])] {
            guard !validDelta(before: baseline, after: invalid, interface: "utun256") else { throw ScopedRouteFailure.changed }
        }
        guard zeovpn_lane_documentation_route("utun256", 1) == -1, errno == EPERM else { throw ScopedRouteFailure.operation }
    }
}
#endif
