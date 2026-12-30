import VPNCore

/// The ranges the user leaves out of one VPN, with what is needed to prove
/// from the kernel's routes that none of them goes into its tunnel.
struct LeftOutRoutes: Sendable {
    let ranges: [IPPrefix]
    let tunnelIndex: UInt32
    /// The tunnel's own addresses, whose host rows may lie in a range.
    let hosts: [IPAddressLiteral]

    /// What to leave out of a plan: the gateway's excludes and the user's.
    static func excludes(_ metadata: EngineNetworkMetadata, leftOut: [IPPrefix]) -> [IPPrefix] {
        metadata.ipv4SplitExclude + metadata.ipv6SplitExclude + leftOut
    }

    /// Whether a row sends any address of a range into the tunnel. Every row
    /// on the tunnel counts, whoever wrote it and scoped or not, but the host
    /// rows of the tunnel's own addresses. A range the system itself keeps
    /// on every interface is never in the list (`NetworkPolicy.canLeaveOut`).
    func isTouched(by rows: [KernelRoute]) -> Bool {
        rows.contains { row in
            row.interfaceIndex == tunnelIndex && ranges.contains { $0.overlaps(row.prefix) }
                && !(row.prefix.length == row.prefix.address.bitWidth && hosts.contains(row.prefix.address))
        }
    }

    /// The check as a condition for going on: why the attempt may not, when
    /// a range is on the tunnel or that could not be ruled out.
    func failure(table: any RouteTable) -> RouteSliceApplier.Failure? {
        switch check(table: table) {
        case .standing: nil
        case .leftOutRouted: .leftOutRouted
        case .lost, .unreadable: .unreadable
        }
    }

    /// `.standing` only when a complete read of every family with a range
    /// proves them all untouched. Reads nothing when there is no range.
    func check(table: any RouteTable) -> RouteStanding {
        var result = RouteStanding.standing
        for family in Set(ranges.map(\.address.family)) {
            guard let rows = try? table.routes(of: family) else {
                result = .unreadable
                continue
            }
            if isTouched(by: rows) { return .leftOutRouted }
        }
        return result
    }
}
