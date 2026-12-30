#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

// PRD #4 M4's root case: a range that one profile leaves out never uses that
// profile's tunnel, and another profile that pushes it gets it. IPv4
// documentation prefixes only.

/// What the routing table must hold inside the case's two networks.
enum LeaveOutTable {
    static let networks = ["198.51.100.0/24", "203.0.113.0/24"].compactMap(IPPrefix.init(rawValue:))

    struct Row: Hashable {
        let prefix: String
        /// Zero for a row that is not a tunnel route of the slice.
        let tunnel: UInt32
    }

    /// Every row that covers or lies in the two networks, except the default
    /// route and the copies that the kernel makes for single addresses.
    static func rows(_ routes: [KernelRoute]) -> [Row] {
        routes.filter { row in
            row.prefix.length > 0 && row.flags & UInt32(RTF_WASCLONED) == 0 && networks.contains { $0.overlaps(row.prefix) }
        }.map { row in
            let isTunnelRoute = RootRouteSliceEvidence.tunnelRoute(row.prefix, index: row.interfaceIndex, in: [row]) == .matching
            return Row(prefix: row.prefix.rawValue, tunnel: isTunnelRoute ? row.interfaceIndex : 0)
        }
    }

    /// Exactly the expected routes, each once, and nothing else.
    static func holds(_ rows: [Row], _ expected: [UInt32: [String]]) -> Bool {
        let wanted = expected.flatMap { tunnel, prefixes in prefixes.map { Row(prefix: $0, tunnel: tunnel) } }
        return rows.count == wanted.count && Set(rows) == Set(wanted) && Set(wanted).count == wanted.count
    }

    /// Whether any row on `tunnel` covers a part of `ranges`: also a default
    /// route, a scoped one, or the kernel's copy for a single address.
    static func touches(_ routes: [KernelRoute], tunnel: UInt32, _ ranges: [IPPrefix]) -> Bool {
        routes.contains { row in row.interfaceIndex == tunnel && ranges.contains { $0.overlaps(row.prefix) } }
    }

    static func selfTest() throws {
        func raw(_ prefix: String, _ index: UInt32, _ flags: Int32 = 0) throws -> KernelRoute {
            guard let prefix = IPPrefix(rawValue: prefix) else { throw GuardFailure.executableUnsafe }
            return KernelRoute(prefix: prefix, gateway: .link(index: index), interfaceIndex: index, flags: UInt32(RTF_UP | flags))
        }
        let ranges = ["198.51.100.0/24", "203.0.113.0/26"].compactMap(IPPrefix.init(rawValue:))
        for (row, isTouched) in [
            (try raw("0.0.0.0/0", 7), true), (try raw("0.0.0.0/0", 7, RTF_IFSCOPE), true), (try raw("0.0.0.0/0", 4), false),
            (try raw("203.0.113.9/32", 7, RTF_HOST | RTF_WASCLONED), true), (try raw("203.0.113.9/32", 8, RTF_HOST | RTF_WASCLONED), false),
            (try raw("203.0.113.64/26", 7), false), (try raw("192.0.2.10/32", 7, RTF_HOST), false),
        ] {
            guard touches([row], tunnel: 7, ranges) == isTouched else { throw GuardFailure.executableUnsafe }
        }
        let rows = [Row(prefix: "203.0.113.64/26", tunnel: 7), Row(prefix: "198.51.100.0/24", tunnel: 8)]
        let expected: [UInt32: [String]] = [7: ["203.0.113.64/26"], 8: ["198.51.100.0/24"]]
        guard holds(rows, expected), holds([], [:]), !holds(rows, [:]), !holds([], expected), !holds(rows + rows, expected),
              !holds(rows, [7: ["203.0.113.64/26", "198.51.100.0/24"]]),
              !holds([rows[0], Row(prefix: "198.51.100.0/24", tunnel: 0)], expected) else { throw GuardFailure.executableUnsafe }
    }
}

/// How the case ends for an error that it did not grade where it happened.
enum LeaveOutOutcome {
    /// Something of the slice was not as it must be: `caseFailed`. The case
    /// could not look, or never got its connections: `inconclusive`.
    static func grade(_ error: any Error) -> RouteSliceMultiFailure {
        switch error {
        case RouteSliceCaseFailure.unavailable: .inconclusive
        case is RouteSliceCaseFailure, is RouteSliceMultiFailure, is RootJourneyFailure: .caseFailed
        default: .inconclusive
        }
    }

    static func selfTest() throws {
        guard grade(RouteSliceCaseFailure.unavailable) == .inconclusive, grade(LaneMessageError.ioFailure) == .inconclusive,
              grade(RouteSliceCaseFailure.routesRemained) == .caseFailed, grade(RouteSliceMultiFailure.journal) == .caseFailed,
              grade(RootJourneyFailure.engineTeardown) == .caseFailed else { throw GuardFailure.executableUnsafe }
    }
}

extension RootRouteSliceMultiCases {
    /// Profile A pushes both networks, and leaves out the first one and a part
    /// of the second one: exactly what Profile B pushes.
    static let leaveOut = [
        RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24", "203.0.113.0/24"], tunnelAddress: "192.0.2.10",
                             leftOut: ["198.51.100.0/24", "203.0.113.0/26"]),
        RootRouteSliceMember(slot: 2, includes: ["198.51.100.0/24", "203.0.113.0/26"], tunnelAddress: "192.0.2.11"),
    ]
}

/// `network-leave-out`, with the members above. While A is up alone, the
/// table holds only the rest of A's second network, on A's tunnel, and the
/// kernel sends no left-out address there. When B is up it gets both ranges
/// and A keeps the rest. For three seconds after B's release is confirmed,
/// no read shows that A took the ranges over; a change between two reads or
/// later is not ruled out. When A has left, nothing remains and the default
/// routes and marked rows are as before. No packet is sent: the routing table and the kernel's
/// choice for an address are the evidence.
///
/// A left-out range on A's tunnel ends as `exposed`, anything else that is
/// not as it must be as `caseFailed`, and missing evidence as `inconclusive`.
/// The lane's last record says so only after everything was cleaned up.
func rootRouteSliceLeaveOut(_ lane: RootRouteSliceMulti, cancellation: LaneCancellation) throws {
    let name = "network-leave-out"
    let rest = ["203.0.113.64/26", "203.0.113.128/25"], leftOut = lane.participants[0].member.leftOut
    var step = "baseline"

    /// Set when the case recorded its own grade.
    var graded: RouteSliceMultiFailure?
    func end(_ failure: RouteSliceMultiFailure, _ reason: String) -> RouteSliceMultiFailure {
        report(name, failure == .inconclusive ? "inconclusive" : "fail", step + "-" + reason)
        graded = failure
        return failure
    }
    /// The interface the kernel picks for `address`, or nil when it has no route.
    func selected(_ address: [UInt8]) throws -> UInt32? {
        var index: UInt32 = 0
        errno = 0
        let (result, code) = address.withUnsafeBufferPointer {
            (zeovpn_lane_readiness_route_select(AF_INET, $0.baseAddress, 0, &index), errno)
        }
        if result == 0 { return index }
        guard code == ESRCH else { throw end(.inconclusive, "kernel-route-question-failed") }
        return nil
    }
    /// The table holds exactly `expected`, and the kernel agrees for one
    /// address of each range. `owner` is the tunnel that must get the ranges
    /// that A leaves out; nil means none of the case's tunnels, `gone` included.
    func require(_ expected: [UInt32: [String]], leftOutTo owner: UInt32?, restTo a: UInt32, gone: UInt32? = nil) throws {
        let routes = try RootRouteSliceEvidence.routes()
        let ranges = leftOut.compactMap(IPPrefix.init(rawValue:))
        guard !LeaveOutTable.touches(routes, tunnel: a, ranges) else { throw end(.exposed, "left-out-range-on-its-own-tunnel") }
        for address: [UInt8] in [[198, 51, 100, 9], [203, 0, 113, 9]] {
            let index = try selected(address)
            guard index != a else { throw end(.exposed, "left-out-address-sent-to-its-own-tunnel") }
            guard index == nil || index != gone else { throw end(.caseFailed, "left-out-address-sent-to-a-gone-tunnel") }
            guard owner == nil || index == owner else { throw end(.caseFailed, "left-out-address-not-in-the-other-tunnel") }
        }
        guard LeaveOutTable.holds(LeaveOutTable.rows(routes), expected) else { throw end(.caseFailed, "routes-unexpected") }
        for address: [UInt8] in [[203, 0, 113, 70], [203, 0, 113, 200]] {
            guard try selected(address) == a else { throw end(.caseFailed, "kept-address-not-in-its-tunnel") }
        }
    }
    /// Connects a member. Its tunnel's number is evidence, so it must be a
    /// real one and not the `other` tunnel's.
    func connect(_ member: Int, other: UInt32? = nil) throws -> (name: String, index: UInt32) {
        let tunnel: String
        do { tunnel = try lane.connect(member) }
        catch RootRunFailure.interrupted { throw RootRunFailure.interrupted }
        catch { throw end(.inconclusive, "not-connected-" + laneFailureLabel(error)) }
        let index = if_nametoindex(tunnel)
        guard index != 0, index != other else { throw end(.inconclusive, "tunnel-number-not-usable") }
        return (tunnel, index)
    }
    /// A reports what it leaves out, and that its other routes are there.
    func requireReportOfA() throws {
        guard let report = lane.report(0, where: { $0.installedRouteCount == rest.count }),
              report.leftOutRoutes.map(\.rawValue) == leftOut, report.failure == nil,
              report.skipped == [.init(prefix: RootRouteSliceMultiEvidence.second, reason: .excluded)]
        else { throw end(.caseFailed, "report-of-a-unexpected") }
    }

    let baseline: [String]
    do {
        baseline = try RootRouteSliceMultiEvidence.requireBaseline()
        guard LeaveOutTable.rows(try RootRouteSliceEvidence.routes()).isEmpty else { throw RouteSliceMultiFailure.baseline }
    } catch {
        report(name, "inconclusive", "test-networks-in-use-or-unreadable")
        throw RouteSliceMultiFailure.inconclusive
    }

    do {
        step = "a-alone"
        let (a, indexA) = try connect(0)
        try requireReportOfA()
        try require([indexA: rest], leftOutTo: nil, restTo: indexA)
        try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: []])

        step = "both"
        let (b, indexB) = try connect(1, other: indexA)
        guard let ofB = lane.report(1, where: { $0.installedRouteCount == 2 }), ofB.skipped.isEmpty, ofB.leftOutRoutes.isEmpty,
              ofB.failure == nil else { throw end(.caseFailed, "report-of-b-unexpected") }
        try requireReportOfA()
        try require([indexA: rest, indexB: lane.participants[1].member.includes], leftOutTo: indexB, restTo: indexA)
        try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: [], b: []])

        step = "b-left"
        try lane.disconnect(1)
        // B's tunnel is gone here. A takeover follows a release by itself,
        // so look for a while.
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        repeat {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            try require([indexA: rest], leftOutTo: nil, restTo: indexA, gone: indexB)
            Thread.sleep(forTimeInterval: 0.1)
        } while ContinuousClock.now < deadline
        try requireReportOfA()
        try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: []])

        step = "a-left"
        try lane.disconnect(0)
        try lane.requireAllGone()
        guard LeaveOutTable.rows(try RootRouteSliceEvidence.routes()).isEmpty else { throw end(.caseFailed, "route-remained") }
        try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    } catch RootRunFailure.interrupted {
        throw RootRunFailure.interrupted
    } catch {
        if let graded { throw graded }
        throw end(LeaveOutOutcome.grade(error), "stopped-" + laneFailureLabel(error))
    }
    report(name, "pass", "left-out-ranges-not-seen-in-their-own-tunnel-and-carried-by-the-other-profile"
        + "-no-takeover-observed-for-3-seconds-baseline-restored")
}
#endif
