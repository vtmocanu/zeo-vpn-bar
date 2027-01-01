#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

// Issue #144: a protection that nobody needs any more, and whose removal is
// refused. The refusal is the lane's; the kernel, the routes, the records and
// the VPNs are real.

/// Routes that stay because the lane refused their removal. They are ours: the
/// lane takes them away, each only while it reads back exactly. Beside them,
/// the keys of the case that must be empty at the end, whoever wrote there.
final class LaneHeldRows: @unchecked Sendable {
    private let lock = NSLock()
    private var rows: [RouteRequest] = []
    private var keys: Set<IPPrefix> = []

    /// Only keys that were empty before the case.
    func watch(_ prefixes: [IPPrefix]) { lock.withLock { keys.formUnion(prefixes) } }
    func add(_ row: RouteRequest) { lock.withLock { rows.append(row) } }
    var all: [RouteRequest] { lock.withLock { rows } }

    /// Returns how many it took away.
    @discardableResult
    func removeStanding(table: any RouteTable = POSIXRouteTable()) throws -> Int {
        var removed = 0
        for row in all where ProtectionRouteMatcher.observe(row, in: try table.routes(of: .ipv4)) == .matching {
            try table.delete(row)
            removed += 1
        }
        return removed
    }

    /// Whatever stands at such a key, also a route that is not ours. A route can
    /// go a moment after its interface.
    func requireGone(table: any RouteTable = POSIXRouteTable(), within limit: Duration = .zero) throws {
        let watched = lock.withLock { keys.union(rows.map(\.prefix)) }
        guard !watched.isEmpty else { return }
        let end = ContinuousClock.now.advanced(by: limit)
        while try table.routes(of: .ipv4).contains(where: { watched.contains($0.prefix) }) {
            guard ContinuousClock.now < end else {
                report("cleanup", "fail", "route-of-the-case-remained")
                throw RouteSliceCaseFailure.routesRemained
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }
}

/// The kernel's table, except that it refuses one removal at one key, once it
/// is told to. It is called inside the helper's network section, so it only
/// counts and notes the route.
final class RefusingRouteTable: RouteTable, @unchecked Sendable {
    struct Writes: Equatable { var adds = 0, changes = 0, deletes = 0 }
    private let lock = NSLock()
    private let table: any RouteTable
    private let key: IPPrefix
    private let held: LaneHeldRows
    private var isArmed = false
    private var count = Writes()

    init(key: IPPrefix, held: LaneHeldRows, table: any RouteTable = POSIXRouteTable()) { (self.key, self.held, self.table) = (key, held, table) }

    /// Every write that was asked for at the key.
    var writes: Writes { lock.withLock { count } }
    func arm() { lock.withLock { isArmed = true } }
    func disarm() { lock.withLock { isArmed = false } }

    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] { try table.routes(of: family) }
    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? { try table.get(prefix, scope: scope) }
    func add(_ request: RouteRequest) throws {
        if request.prefix == key { lock.withLock { count.adds += 1 } }
        try table.add(request)
    }
    func change(_ request: RouteRequest) throws {
        if request.prefix == key { lock.withLock { count.changes += 1 } }
        try table.change(request)
    }
    func delete(_ request: RouteRequest) throws {
        let isRefused = request.prefix == key && lock.withLock {
            count.deletes += 1
            guard isArmed else { return false }
            isArmed = false
            // On the list before anybody can hear of the refusal.
            held.add(request)
            return true
        }
        if isRefused { throw RouteTableError.unavailable(errno: EBUSY) }
        try table.delete(request)
    }
}

/// What the case puts in the place of the helper's own parts.
struct RefusedRemovalScene {
    let held = LaneHeldRows()
    let resolvers = LaneResolvers([RootRouteSliceMultiEvidence.resolver, RootRouteSliceMultiEvidence.secondResolver])
    let table: RefusingRouteTable
    init() { table = RefusingRouteTable(key: RootRouteSliceMultiEvidence.secondResolverHost, held: held) }

    func addSeams(to environment: inout EngineEnvironment) {
        environment.routes = table
        environment.networkSnapshot = LaneResolverSnapshot(resolvers)
    }

    /// Its table refuses exactly one removal, of the one key, and only when told to.
    static func selfTest() throws {
        final class Kernel: RouteTable, @unchecked Sendable {
            var rows: [KernelRoute] = [], deleted: [IPPrefix] = []
            func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] { rows }
            func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? { nil }
            func add(_ request: RouteRequest) throws {
                guard case .address(let gateway, _) = request.gateway else { throw RouteTableError.invalidRequest }
                rows.append(.init(prefix: request.prefix, gateway: .address(gateway, scope: 0), interfaceIndex: request.interfaceIndex,
                                  flags: ProtectionRouteMatcher.expectedFlags(request)))
            }
            func change(_ request: RouteRequest) throws {}
            func delete(_ request: RouteRequest) throws { deleted.append(request.prefix); rows.removeAll { $0.prefix == request.prefix } }
        }
        typealias Evidence = RootRouteSliceMultiEvidence
        let kernel = Kernel(), held = LaneHeldRows()
        let table = RefusingRouteTable(key: Evidence.secondResolverHost, held: held, table: kernel)
        let first = LaneWayOut.via("198.51.100.1", 7, to: Evidence.resolverHost), second = LaneWayOut.via("198.51.100.1", 7, to: Evidence.secondResolverHost)
        try table.add(first); try table.add(second); try table.delete(second); try table.add(second)
        table.arm()
        try table.delete(first)
        guard held.all.isEmpty else { throw GuardFailure.executableUnsafe }
        do { try table.delete(second); throw GuardFailure.executableUnsafe } catch RouteTableError.unavailable {}
        guard held.all == [second], kernel.rows.map(\.prefix) == [Evidence.secondResolverHost],
              table.writes == .init(adds: 2, changes: 0, deletes: 2) else { throw GuardFailure.executableUnsafe }
        do { try held.requireGone(table: kernel); throw GuardFailure.executableUnsafe } catch RouteSliceCaseFailure.routesRemained {}
        // Another route at the key is not ours to take away, and not clean either.
        let ours = kernel.rows
        kernel.rows = []
        try kernel.add(LaneWayOut.via("198.51.100.2", 7, to: Evidence.secondResolverHost))
        guard try held.removeStanding(table: kernel) == 0, kernel.rows.count == 1 else { throw GuardFailure.executableUnsafe }
        do { try held.requireGone(table: kernel); throw GuardFailure.executableUnsafe } catch RouteSliceCaseFailure.routesRemained {}
        kernel.rows = ours
        guard try held.removeStanding(table: kernel) == 1 else { throw GuardFailure.executableUnsafe }
        try held.requireGone(table: kernel)
        // Once only, and never after it was told to stop.
        try table.add(second); try table.delete(second)
        table.arm(); table.disarm()
        try table.add(second); try table.delete(second)
        guard held.all == [second], kernel.rows.isEmpty else { throw GuardFailure.executableUnsafe }
        // A key that is only watched is never emptied by the lane, and never clean while something is there.
        let watching = LaneHeldRows()
        watching.watch([Evidence.resolverHost])
        try watching.requireGone(table: kernel)
        try kernel.add(first)
        guard try watching.removeStanding(table: kernel) == 0, kernel.rows.count == 1 else { throw GuardFailure.executableUnsafe }
        do { try watching.requireGone(table: kernel); throw GuardFailure.executableUnsafe } catch RouteSliceCaseFailure.routesRemained {}
    }
}

extension RootRouteSliceMultiCases {
    /// A and B cover both documentation resolvers, C too, under three keys.
    static let refusedRemoval = [
        RootRouteSliceMember(slot: 1, includes: ["203.0.113.0/26"], tunnelAddress: "192.0.2.10", staysLong: true),
        RootRouteSliceMember(slot: 2, includes: ["203.0.113.32/27"], tunnelAddress: "192.0.2.11", staysLong: true),
        RootRouteSliceMember(slot: 3, includes: ["203.0.113.0/24"], tunnelAddress: "192.0.2.12", staysLong: true),
    ]
}

/// `network-removal-refused`: two VPNs cover two documentation resolvers, and
/// A holds the protections of both. One address is no resolver any more, and
/// the lane refuses the one removal that follows. Required:
///
/// - The old route stays as it is, its record says `removing`, and the helper
///   never writes at its key again, also when the way out moves.
/// - The other protection follows the way out in place, and both VPNs stay.
/// - A new VPN is refused while this clean-up is open. That lasts until A
///   disconnects, also after the route and its record have gone.
/// - A's disconnect is clean, and then the new VPN connects. Nobody asks for a
///   clean-up.
///
/// The answer to the refused start has no reason yet, so that it is this
/// clean-up is shown only by the same start working after A has gone.
func rootRouteSliceRefusedRemoval(_ lane: RootRouteSliceMulti, scene: RefusedRemovalScene, cancellation: LaneCancellation) throws {
    typealias Evidence = RootRouteSliceMultiEvidence
    typealias Record = LeaseJournalSnapshot.ProtectionRoute
    let test = NetworkChangeCase("network-removal-refused")
    let host = Evidence.resolverHost, old = Evidence.secondResolverHost
    let nets = ["192.0.2.16/28", "198.51.100.0/24"].map { IPPrefix(rawValue: $0)! }
    let baseline: [String]
    do {
        baseline = try Evidence.requireBaseline()
        // An interface of an earlier run can still carry such a route.
        guard !(try RootRouteSliceEvidence.routes()).contains(where: { nets.contains($0.prefix) }),
              (UInt32(4096)...UInt32(4223)).allSatisfy({ if_nametoindex("feth\($0)") == 0 }) else { throw RouteSliceMultiFailure.baseline }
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
    func destroy(_ feths: [(unit: UInt32, index: UInt32)]) throws {
        for feth in feths where if_nametoindex("feth\(feth.unit)") == feth.index { _ = zeovpn_lane_feth_clone(feth.unit, 0, feth.index) }
        guard try wait(.seconds(5), { feths.allSatisfy { if_nametoindex("feth\($0.unit)") == 0 } }) else {
            throw test.end(.inconclusive, "test-interface-remained")
        }
    }
    /// Two interfaces with an address each; the routers are on their networks.
    func makePair(avoiding used: [UInt32] = []) throws -> [(unit: UInt32, index: UInt32)] {
        let feths = try rootRouteSliceFethPair(lane.resources, caseName: test.name, avoiding: used)
        guard zeovpn_lane_feth_address_id(feths[0].unit, feths[0].index, 2) == 0,
              zeovpn_lane_feth_address_id(feths[1].unit, feths[1].index, 1) == 0 else { throw test.end(.inconclusive, "address-not-set") }
        return feths
    }
    func record(_ request: RouteRequest, _ phase: Record.Phase) throws -> Record {
        guard case .address(let gateway, _) = request.gateway else { throw RouteSliceMultiFailure.setup }
        return Record(destination: request.prefix.rawValue, gatewayKind: .address, gateway: gateway.rawValue, gatewayIndex: nil,
                      gatewayScope: 0, interfaceIndex: request.interfaceIndex, scoped: false, phase: phase)
    }
    /// The records of every connected VPN, by its interface.
    func records() throws -> [String: [Record]] {
        let engines = try RootRouteSliceEvidence.journal(lane.root).snapshot.leases.compactMap(\.engine)
        return Dictionary(engines.map { ("utun\($0.interfaceUnit)", ($0.network?.protectionRoutes ?? []).sorted { $0.destination < $1.destination }) },
                          uniquingKeysWith: { first, _ in first })
    }
    func requireConnected(_ slots: [Int]) throws {
        for slot in slots {
            guard let up = lane.report(slot, where: { $0.installedRouteCount == 1 }), up.failure == nil,
                  lane.participants[slot].relay?.terminalProgress == nil else { throw test.end(.caseFailed, "vpn-not-kept") }
        }
    }
    func requireNoCleanupAsked() throws {
        guard !lane.participants.contains(where: \.recorder.askedForCleanup) else { throw test.end(.caseFailed, "clean-up-was-asked-for") }
    }
    /// The third VPN is refused, and the old key is left alone.
    func requireRefusal(_ writes: RefusingRouteTable.Writes) throws {
        guard let answer = try lane.refusedStart(2) else { throw test.end(.caseFailed, "start-ended-without-an-answer-of-the-helper") }
        guard answer == .quiescing else { throw test.end(.caseFailed, "start-refused-as-\(answer.rawValue)") }
        guard scene.table.writes == writes else { throw test.end(.caseFailed, "helper-wrote-at-the-old-key") }
        try requireNoCleanupAsked()
    }

    let trialRow = LaneHeldRows()
    lane.resources.record(trialRow)
    lane.resources.record(scene.held)
    // All were empty at the baseline. Whatever ends the case, they are looked at last.
    scene.held.watch(Evidence.hosts + [Evidence.underlying])
    defer { way.removeIfStanding() }
    // First: the engines can then end as always, also after a failure.
    defer { scene.table.disarm(); _ = try? scene.held.removeStanding() }
    try test.run {
        // Without this, nobody knows what a run that is cut off leaves behind.
        test.step = "control"
        let kernel = POSIXRouteTable()
        let trial = try makePair()
        let like = LaneWayOut.via("198.51.100.1", trial[1].index, to: old)
        // Only a route that the kernel took from us is ours. The one error that
        // is tried again wrote nothing: its network is not there yet.
        guard try wait(.seconds(5), {
            do { try kernel.add(like) } catch RouteTableError.unavailable(errno: ENETUNREACH) { return false } catch RouteTableError.unavailable(let code) {
                throw test.end(.inconclusive, "route-refused-with-errno-\(code)")
            } catch {
                throw test.end(.inconclusive, "route-refused-or-not-proven")
            }
            trialRow.add(like)
            return true
        }), try observe(like) == .matching else { throw test.end(.inconclusive, "route-not-added") }
        try destroy(trial)
        guard try wait(.seconds(5), { try !RootRouteSliceEvidence.routes().contains { $0.prefix == old } }) else {
            throw test.end(.inconclusive, "route-outlived-its-interface")
        }

        test.step = "way-out"
        let feths = try makePair(avoiding: trial.map(\.unit))
        let first = LaneWayOut.via("198.51.100.1", feths[1].index), other = LaneWayOut.via("192.0.2.17", feths[0].index)
        guard try wait(.seconds(5), { try way.set(first) }) else { throw test.end(.inconclusive, "own-route-not-added") }

        test.step = "connected"
        let a = try lane.connect(0), b = try lane.connect(1)
        let kept = LaneWayOut.via("198.51.100.1", feths[1].index, to: host), stale = LaneWayOut.via("198.51.100.1", feths[1].index, to: old)
        guard try observe(kept) == .matching, try observe(stale) == .matching else { throw test.end(.caseFailed, "protection-unexpected") }
        let both = [a: [try record(kept, .applied), try record(stale, .applied)], b: []]
        guard try wait(.seconds(2), { try records() == both }) else { throw test.end(.caseFailed, "protections-not-recorded") }
        try requireConnected([0, 1])
        guard scene.table.writes == .init(adds: 1, changes: 0, deletes: 0) else { throw test.end(.caseFailed, "writes-unexpected") }

        test.step = "removal-refused"
        scene.table.arm()
        scene.resolvers.set([Evidence.resolver])
        let open = [a: [try record(kept, .applied), try record(stale, .removing)], b: []]
        guard try wait(.seconds(15), { try !scene.held.all.isEmpty && records() == open }) else { throw test.end(.caseFailed, "removal-not-recorded") }
        let writes = RefusingRouteTable.Writes(adds: 1, changes: 0, deletes: 1)
        guard scene.held.all == [stale], scene.table.writes == writes, try observe(stale) == .matching, try observe(kept) == .matching else {
            throw test.end(.caseFailed, "routes-unexpected")
        }
        try requireConnected([0, 1])

        test.step = "router-changed"
        let moved = LaneWayOut.via("192.0.2.17", feths[0].index, to: host)
        let window = ProtectionRowSampler(allowed: [kept, moved])
        try window.start()
        do {
            guard try way.set(other) else { throw test.end(.inconclusive, "own-route-not-changed") }
            guard try wait(.seconds(15), { try observe(moved) == .matching }) else { throw test.end(.caseFailed, "protection-did-not-follow") }
        } catch {
            window.stop()
            guard !cancellation.isRequested else { throw error }
            do { try window.record(test.name + "-window") } catch { throw test.end(.caseFailed, "protection-missing") }
            throw error
        }
        window.stop()
        try window.record(test.name + "-window")
        // The old record still names the old router.
        let followed = [a: [try record(moved, .applied), try record(stale, .removing)], b: []]
        guard try wait(.seconds(2), { try records() == followed }) else { throw test.end(.caseFailed, "records-unexpected") }
        guard try observe(stale) == .matching, scene.table.writes == writes else { throw test.end(.caseFailed, "old-route-touched") }
        try requireConnected([0, 1])

        test.step = "third-vpn"
        try requireRefusal(writes)
        guard try records() == followed, try observe(stale) == .matching else { throw test.end(.caseFailed, "old-route-touched") }

        test.step = "route-taken-away"
        guard try scene.held.removeStanding() == 1 else { throw test.end(.inconclusive, "route-not-taken-away") }
        // Before the next start: it is then refused although nothing is left of it.
        guard try wait(.seconds(15), { try records() == [a: [record(moved, .applied)], b: []] }) else { throw test.end(.caseFailed, "record-remained") }
        try requireRefusal(writes)
        try requireConnected([0, 1])

        test.step = "holder-left"
        try lane.disconnect(0)
        guard try observe(moved) == .matching, try wait(.seconds(2), { try records() == [b: [record(moved, .applied)]] }) else {
            throw test.end(.caseFailed, "protection-not-kept-for-the-other-vpn")
        }
        let c = try lane.connect(2)
        try Evidence.requireTunnelRoute(Evidence.thirdUpper, on: b)
        try Evidence.requireTunnelRoute(Evidence.third, on: c)
        try Evidence.requireEngines(lane.root, [b: [host.rawValue], c: []])
        // The new VPN shares it as it is: the same router, and no other record.
        guard try observe(moved) == .matching, try records() == [b: [record(moved, .applied)], c: []] else {
            throw test.end(.caseFailed, "protection-changed-by-the-new-vpn")
        }
        try requireConnected([1, 2])
        try requireNoCleanupAsked()

        test.step = "left"
        try lane.disconnect(1)
        try lane.disconnect(2)
        try lane.requireAllGone()
        guard !(try RootRouteSliceEvidence.routes()).contains(where: { Evidence.hosts.contains($0.prefix) }) else {
            throw test.end(.caseFailed, "protection-remained")
        }
        guard scene.table.writes == writes else { throw test.end(.caseFailed, "helper-wrote-at-the-old-key") }
        try requireNoCleanupAsked()
        try way.remove()
        try destroy(feths)
        try Evidence.requireRestored(lane.root, baseline: baseline)
        guard window.held else { throw test.end(.inconclusive, "window-incomplete") }
    }
    report(test.name, "pass", "the-test-refused-the-removal-and-everything-after-that-is-real-old-route-kept-once-asked-other-protection-followed"
           + "-new-vpn-refused-until-the-holder-left-one-open-removal-only")
}
#endif
