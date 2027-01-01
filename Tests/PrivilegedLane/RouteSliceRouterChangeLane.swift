#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

/// The case's own route that stands for the Mac's way out: 203.0.113.0/25.
/// Touched only while it reads back as exactly what the case wrote last.
private final class LaneWayOut {
    private let table = POSIXRouteTable()
    private(set) var written: RouteRequest?

    static func via(_ gateway: String, _ index: UInt32, to prefix: IPPrefix = RootRouteSliceMultiEvidence.underlying) -> RouteRequest {
        RouteRequest(prefix: prefix, gateway: .address(IPAddressLiteral(rawValue: gateway)!), interfaceIndex: index, scoped: false)
    }

    func stands() throws -> Bool {
        guard let written else { return false }
        return ProtectionRouteMatcher.observeTunnelRoute(written, in: try RootRouteSliceEvidence.routes()) == .matching
    }

    /// Changes the route in place, or adds it when there is none at the key.
    func set(_ target: RouteRequest) throws -> Bool {
        if try stands() {
            do { try table.change(target) } catch { return false }
        } else {
            // Also refused by the kernel when somebody else's is there.
            written = nil
            do { try table.add(target) } catch { return false }
        }
        written = target
        return try stands()
    }

    func remove() throws {
        guard try stands(), let written else { throw RouteSliceMultiFailure.foreignChanged }
        try table.delete(written)
        self.written = nil
    }

    /// After a failure: an exact match only. The rest goes with the interfaces.
    func removeIfStanding() { if (try? stands()) == true { try? remove() } }
}

/// `network-router-change`: two VPNs whose ranges cover one documentation
/// resolver share its protection route. The way out of the Mac to it is the
/// case's own route, over two fixture interfaces.
///
/// First the way out moves to another router on the other interface, with no
/// VPN coming or going: within 15 seconds the helper points the protection at
/// it, in place. Every readable dump holds exactly one of the two routes.
/// Then that interface loses its address, as when a network goes, and the
/// case takes its own route along if the kernel kept it; the Mac's default
/// route, if it has one, is the way out meanwhile. What the kernel does with
/// the routes is a measurement, and so is how long the
/// address was routed into a tunnel. With a way out again, the protection
/// must name it within 15 seconds, and both VPNs stay. At the end no
/// protection is left.
func rootRouteSliceRouterChange(_ lane: RootRouteSliceMulti, cancellation: LaneCancellation) throws {
    typealias Evidence = RootRouteSliceMultiEvidence
    let test = NetworkChangeCase("network-router-change")
    let host = Evidence.resolverHost, address: [UInt8] = [203, 0, 113, 53]
    let nets = ["192.0.2.16/28", "198.51.100.0/24"].map { IPPrefix(rawValue: $0)! }
    let baseline: [String]
    do {
        baseline = try Evidence.requireBaseline()
        guard !(try RootRouteSliceEvidence.routes()).contains(where: { nets.contains($0.prefix) }) else { throw RouteSliceMultiFailure.baseline }
    } catch {
        report(test.name, "inconclusive", "test-networks-in-use-or-unreadable")
        throw RouteSliceMultiFailure.inconclusive
    }
    let way = LaneWayOut()

    /// Looks until `holds`, and says whether it ever did.
    func wait(_ limit: Duration, _ holds: () throws -> Bool) throws -> Bool {
        let end = ContinuousClock.now.advanced(by: limit)
        while true {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            if try holds() { return true }
            guard ContinuousClock.now < end else { return false }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }
    func observe(_ request: RouteRequest) throws -> ProtectionRouteObservation {
        ProtectionRouteMatcher.observe(request, in: try RootRouteSliceEvidence.routes())
    }

    defer { way.removeIfStanding() }
    try test.run {
        test.step = "way-out"
        let feths = try rootRouteSliceFethPair(lane.resources, caseName: test.name)
        guard zeovpn_lane_feth_address_id(feths[0].unit, feths[0].index, 2) == 0,
              zeovpn_lane_feth_address_id(feths[1].unit, feths[1].index, 1) == 0 else { throw test.end(.inconclusive, "address-not-set") }
        let first = LaneWayOut.via("198.51.100.1", feths[1].index), other = LaneWayOut.via("192.0.2.17", feths[0].index)
        let second = LaneWayOut.via("198.51.100.2", feths[1].index)
        guard try wait(.seconds(5), { try way.set(first) }) else { throw test.end(.inconclusive, "own-route-not-added") }

        test.step = "connected"
        let a = try lane.connect(0), b = try lane.connect(1), tunnels = [if_nametoindex(a), if_nametoindex(b)]
        let protected = LaneWayOut.via("198.51.100.1", feths[1].index, to: host)
        guard !tunnels.contains(0), try observe(protected) == .matching else { throw test.end(.caseFailed, "protection-unexpected") }
        /// Both VPNs with their routes and without a failure, and one record,
        /// of exactly this protection. The helper writes `applied` after it has
        /// read the route back, so the route can be there a moment before.
        func requireBoth(_ protection: RouteRequest) throws {
            guard case .address(let gateway, _) = protection.gateway else { throw RouteSliceMultiFailure.setup }
            let record = LeaseJournalSnapshot.ProtectionRoute(
                destination: host.rawValue, gatewayKind: .address, gateway: gateway.rawValue, gatewayIndex: nil, gatewayScope: 0,
                interfaceIndex: protection.interfaceIndex, scoped: false, phase: .applied)
            guard try wait(.seconds(2), {
                let engines = try RootRouteSliceEvidence.journal(lane.root).snapshot.leases.compactMap(\.engine)
                return engines.first { "utun\($0.interfaceUnit)" == a }?.network?.protectionRoutes == [record]
            }) else { throw test.end(.caseFailed, "protection-not-recorded") }
            try Evidence.requireTunnelRoute(Evidence.thirdLow, on: a)
            try Evidence.requireTunnelRoute(Evidence.thirdUpper, on: b)
            try Evidence.requireEngines(lane.root, [a: [host.rawValue], b: []])
            for slot in 0...1 {
                guard let up = lane.report(slot, where: { $0.installedRouteCount == 1 }), up.failure == nil else {
                    throw test.end(.caseFailed, "vpn-not-kept")
                }
            }
        }
        try requireBoth(protected)

        test.step = "router-changed"
        let moved = LaneWayOut.via("192.0.2.17", feths[0].index, to: host)
        let window = ProtectionRowSampler(allowed: [protected, moved])
        try window.start()
        do {
            guard try way.set(other) else { throw test.end(.inconclusive, "own-route-not-changed") }
            guard try wait(.seconds(15), { try observe(moved) == .matching }) else { throw test.end(.caseFailed, "protection-did-not-follow") }
        } catch {
            window.stop()
            guard !cancellation.isRequested else { throw error }
            // A look without the route counts more than a case that could not be decided.
            do { try window.record(test.name + "-window") } catch { throw test.end(.caseFailed, "protection-missing") }
            throw error
        }
        window.stop()
        try window.record(test.name + "-window")
        try requireBoth(moved)

        test.step = "network-left"
        guard zeovpn_lane_feth_remove_address(feths[0].unit, feths[0].index) == 0 else { throw test.end(.inconclusive, "address-not-removed") }
        let isWayKept = try way.stands()
        // The case's own route goes with its network, also when macOS kept it.
        if isWayKept { try way.remove() }
        // Longer than one look of the helper.
        let left = ContinuousClock.now
        var captured: ContinuousClock.Instant?, longest = Duration.zero, sawProtectionGo = false
        _ = try wait(.seconds(8)) {
            let now = ContinuousClock.now
            if try !RootRouteSliceEvidence.routes().contains(where: { $0.prefix == host }) { sawProtectionGo = true }
            if let index = try test.selected(address), tunnels.contains(index) {
                if captured == nil { captured = now }
                longest = max(longest, now - captured!)
            } else { captured = nil }
            return false
        }
        report(test.name, "measured", "kernel-\(sawProtectionGo ? "removed" : "kept")-the-protection-and-\(isWayKept ? "kept" : "removed")-the-way-out"
               + "-longest-time-in-a-tunnel-\(longest.components.seconds * 1_000 + longest.components.attoseconds / 1_000_000_000_000_000)-ms"
               + "-of-\((ContinuousClock.now - left).components.seconds)-s")

        test.step = "way-out-again"
        guard try wait(.seconds(5), { try way.set(second) }) else { throw test.end(.inconclusive, "own-route-not-set") }
        let last = LaneWayOut.via("198.51.100.2", feths[1].index, to: host)
        guard try wait(.seconds(15), { try observe(last) == .matching }) else { throw test.end(.caseFailed, "protection-did-not-come-back") }
        guard try test.selected(address) == feths[1].index else { throw test.end(.caseFailed, "kernel-does-not-use-the-protection") }
        try requireBoth(last)

        test.step = "left"
        try lane.disconnect(0)
        guard try observe(last) == .matching else { throw test.end(.caseFailed, "protection-not-kept-for-the-other-vpn") }
        try lane.disconnect(1)
        try lane.requireAllGone()
        guard !(try RootRouteSliceEvidence.routes()).contains(where: { $0.prefix == host }) else { throw test.end(.caseFailed, "protection-remained") }
        try way.remove()
        for feth in feths where if_nametoindex("feth\(feth.unit)") == feth.index { _ = zeovpn_lane_feth_clone(feth.unit, 0, feth.index) }
        guard try wait(.seconds(5), { feths.allSatisfy { if_nametoindex("feth\($0.unit)") == 0 } }) else {
            throw test.end(.inconclusive, "test-interface-remained")
        }
        try Evidence.requireRestored(lane.root, baseline: baseline)
        guard window.held else { throw test.end(.inconclusive, "window-incomplete") }
    }
    report(test.name, "pass", "protection-followed-the-router-in-place-and-came-back-after-the-network-left-both-vpns-kept-none-left-behind")
}
#endif
