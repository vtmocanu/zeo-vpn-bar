#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport

enum ScopedRouteFailure: Error { case existing, changed, operation, identity }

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

    private static func isTarget(_ row: String) -> Bool {
        let destination = row.split(separator: " ").first
        return destination == "198.51.100.77" || destination == "198.51.100.77/32"
    }

    static func validDelta(before: Set<String>, after: Set<String>, interface: String) -> Bool {
        let added = after.subtracting(before)
        return before.isSubset(of: after) && added.count == 1 && added.allSatisfy { row in
            let fields = row.split(separator: " ")
            return fields.count >= 4 && isTarget(row) && fields[2].contains("H") && fields[2].contains("I")
                && String(fields[3]) == interface
        }
    }

    func install() throws {
        guard !needsRemoval, if_nametoindex(interface) == index else { throw ScopedRouteFailure.identity }
        // A timed-out reply can follow a completed ADD; keep cleanup armed.
        needsRemoval = true
        if zeovpn_lane_documentation_route(interface, 1, 1) != 0 {
            let code = errno
            if code != ETIMEDOUT && code != EIO { needsRemoval = false }
            throw ScopedRouteFailure.operation
        }
    }

    func remove() throws {
        guard needsRemoval else { return }
        guard if_nametoindex(interface) == index else { throw ScopedRouteFailure.identity }
        if zeovpn_lane_documentation_route(interface, 0, 2) != 0 {
            guard errno == ESRCH,
                  try !LaneRoutes.capture(interface: interface).contains(where: {
                      let fields = $0.split(separator: " ")
                      return Self.isTarget($0) && fields.count >= 4 && String(fields[3]) == interface
                  }) else { throw ScopedRouteFailure.operation }
        }
        needsRemoval = false
    }

    func verifyRestored() throws {
        guard !needsRemoval else { throw ScopedRouteFailure.changed }
        let after = try LaneRoutes.capture(interface: interface)
        guard after == before else {
            LaneRoutes.reportDelta(site: "scoped-route-restore", before: before, after: after, testInterface: interface)
            throw ScopedRouteFailure.changed
        }
    }

    static func selfTest() throws {
        let baseline: Set<String> = ["default link#1 UG en0"]
        let valid = baseline.union(["198.51.100.77 link#42 UHIS utun256"])
        guard validDelta(before: baseline, after: valid, interface: "utun256") else { throw ScopedRouteFailure.changed }
        for invalid in [baseline, valid.union(["198.51.100.78 link#42 UHIS utun256"]),
                        Set(["198.51.100.77 link#42 UHIS utun256"]),
                        baseline.union(["198.51.100.77 link#42 UHS utun256"]),
                        baseline.union(["198.51.100.77 link#42 UHIS en0"]),
                        baseline.union(["198.51.100/24 link#42 UIS utun256"])] {
            guard !validDelta(before: baseline, after: invalid, interface: "utun256") else { throw ScopedRouteFailure.changed }
        }
        guard zeovpn_lane_documentation_route("utun256", 1, 1) == -1, errno == EPERM else { throw ScopedRouteFailure.operation }
    }
}
#endif
