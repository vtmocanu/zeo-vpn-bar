#if DEBUG
import Darwin
import Foundation

struct RouteStabilityRecord: Encodable {
    let caseID = "route-stability"
    let snapshots: Int
    let seconds = 60
    let nonTunnelChangedSnapshots: Int
    let otherTunnelChangedSnapshots: Int
}

func routeStabilityProbe() throws {
    guard getuid() != 0, geteuid() != 0 else { throw GuardFailure.desktopRequired }
    let start = ContinuousClock.now
    var previous: (Set<String>, Set<String>)?
    var nonTunnelChanges = 0
    var tunnelChanges = 0
    func wait(until target: ContinuousClock.Instant) {
        let duration = ContinuousClock.now.duration(to: target).components
        let seconds = Double(duration.seconds) + Double(duration.attoseconds) / 1_000_000_000_000_000_000
        if seconds > 0 { Thread.sleep(forTimeInterval: seconds) }
    }
    for index in 0..<120 {
        wait(until: start.advanced(by: .milliseconds(index * 500)))
        // Exact lane normalizer; the sampling partition never changes the
        // root cases' whole-table comparisons or their fatal tunnel deltas.
        let rows = try LaneRoutes.capture(interface: nil)
        let tunnels = Set(rows.filter { row in
            let fields = row.split(separator: " ")
            return fields.count >= 4 && fields[3].hasPrefix("utun")
        })
        let other = rows.subtracting(tunnels)
        if let previous {
            if previous.0 != other { nonTunnelChanges += 1 }
            if previous.1 != tunnels { tunnelChanges += 1 }
        }
        previous = (other, tunnels)
    }
    wait(until: start.advanced(by: .seconds(60)))
    let record = RouteStabilityRecord(snapshots: 120, nonTunnelChangedSnapshots: nonTunnelChanges,
                                      otherTunnelChangedSnapshots: tunnelChanges)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    _ = writeLaneReport(try encoder.encode(record) + Data([10]), to: STDOUT_FILENO)
}
#endif
