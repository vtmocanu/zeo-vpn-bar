#if DEBUG
import Darwin
import Foundation
@testable import LocalChecks
import PrivilegedIPC
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

// PRD #4's root cases for a connected VPN whose surroundings change: a local
// network that takes one of its ranges (M5), and a gateway that stops
// answering (M6). IPv4 documentation prefixes only, and a stand-in gateway.

/// The local network that the first case brings up after the VPN.
enum LaterLocalNetwork {
    static let prefix = RootRouteSliceMultiEvidence.second
    /// The rule of the lane's network reader: this one network stands for a
    /// private one, since a test uses none of those.
    static func yields(_ network: IPPrefix) -> Bool { network == prefix || LocalNetworkCollision.isOrdinary(network) }

    /// What the report must say, from what the kernel does.
    static func reason(networkIsSelected: Bool) -> EngineNetworkReport.SkipReason {
        networkIsSelected ? .localNetwork : .localNetworkUnreachable
    }

    /// The tunnel routes on `tunnel`, sorted. Copies for one address are not
    /// routes of the helper.
    static func tunnelRoutes(_ routes: [KernelRoute], tunnel: UInt32) -> [String] {
        LeaveOutTable.rows(routes).filter { $0.tunnel == tunnel }.map(\.prefix).sorted()
    }

    static func selfTest() throws {
        guard yields(prefix), !yields(RootRouteSliceMultiEvidence.third), !LocalNetworkCollision.isOrdinary(prefix),
              reason(networkIsSelected: true) == .localNetwork, reason(networkIsSelected: false) == .localNetworkUnreachable
        else { throw GuardFailure.executableUnsafe }
    }
}

/// Packets that the kernel counted as sent into a tunnel.
enum TunnelCount {
    static let datagrams = 20
    /// The system can send a few of its own meanwhile, never fewer than ours.
    static func isPlausible(_ growth: UInt64) -> Bool { (UInt64(datagrams)...UInt64(datagrams + 10)).contains(growth) }

    static func selfTest() throws {
        guard isPlausible(20), isPlausible(30), !isPlausible(0), !isPlausible(19), !isPlausible(31), !isPlausible(40) else {
            throw GuardFailure.executableUnsafe
        }
    }
}

/// How long the unanswered connection may stand: the runner gives it up after
/// two minutes and tries once more.
enum FrozenVPNTiming {
    static func isRescue(after held: Duration) -> Bool { held >= .seconds(110) && held <= .seconds(150) }

    static func selfTest() throws {
        guard isRescue(after: .seconds(120)), !isRescue(after: .seconds(60)), !isRescue(after: .seconds(170)) else {
            throw GuardFailure.executableUnsafe
        }
    }
}

extension RootRouteSliceMultiCases {
    static let localRange = [RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24", "203.0.113.0/24"], tunnelAddress: "192.0.2.10")]
    static let silentVPN = [RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24", "203.0.113.0/24"], tunnelAddress: "192.0.2.10",
                                                 freezes: true)]
}

/// Records and grades for one case. The first grade stands.
private final class NetworkChangeCase {
    let name: String
    var step = "baseline"
    private var graded: RouteSliceMultiFailure?
    init(_ name: String) { self.name = name }

    func end(_ failure: RouteSliceMultiFailure, _ reason: String) -> RouteSliceMultiFailure {
        report(name, failure == .inconclusive ? "inconclusive" : "fail", step + "-" + reason)
        graded = failure
        return failure
    }

    /// The interface the kernel picks for `address`; nil without a route.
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

    func baseline() throws -> [String] {
        do {
            let baseline = try RootRouteSliceMultiEvidence.requireBaseline()
            guard LeaveOutTable.rows(try RootRouteSliceEvidence.routes()).isEmpty else { throw RouteSliceMultiFailure.baseline }
            return baseline
        } catch {
            report(name, "inconclusive", "test-networks-in-use-or-unreadable")
            throw RouteSliceMultiFailure.inconclusive
        }
    }

    func connect(_ lane: RootRouteSliceMulti) throws -> (name: String, index: UInt32) {
        let tunnel: String
        do { tunnel = try lane.connect(0) }
        catch RootRunFailure.interrupted { throw RootRunFailure.interrupted }
        catch { throw end(.inconclusive, "not-connected-" + laneFailureLabel(error)) }
        let index = if_nametoindex(tunnel)
        guard index != 0 else { throw end(.inconclusive, "tunnel-number-not-usable") }
        guard let up = lane.report(0, where: { $0.installedRouteCount == 2 }), up.skipped.isEmpty, up.failure == nil else {
            throw end(.caseFailed, "report-unexpected")
        }
        return (tunnel, index)
    }

    /// Ends the VPN and requires everything as before the case.
    func leave(_ lane: RootRouteSliceMulti, baseline: [String]) throws {
        step = "left"
        try lane.disconnect(0)
        try lane.requireAllGone()
        guard LeaveOutTable.rows(try RootRouteSliceEvidence.routes()).isEmpty else { throw end(.caseFailed, "route-remained") }
        try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    }

    func run(_ body: () throws -> Void) throws {
        do { try body() }
        catch RootRunFailure.interrupted { throw RootRunFailure.interrupted }
        catch {
            if let graded { throw graded }
            throw end(LeaveOutOutcome.grade(error), "stopped-" + laneFailureLabel(error))
        }
    }
}

/// `network-local-range`: a VPN holds two ranges; then a local network with
/// the addresses of the first one comes up on a fixture interface. Within 30
/// seconds the helper takes that route off the tunnel and reports it, and the
/// VPN and its other route stay for ten seconds more. When the network is
/// gone, the route is back on the tunnel and the report is clean.
///
/// Whether the kernel then uses the local network is a measurement: nobody
/// configures this interface but the case, so the system may not put its own
/// route back. The report must match what the kernel does, either way.
func rootRouteSliceLocalRange(_ lane: RootRouteSliceMulti, cancellation: LaneCancellation) throws {
    let test = NetworkChangeCase("network-local-range")
    let lan = LaterLocalNetwork.prefix.rawValue, other = RootRouteSliceMultiEvidence.third.rawValue
    let baseline = try test.baseline()

    func look() throws -> [KernelRoute] {
        guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
        return try RootRouteSliceEvidence.routes()
    }
    try test.run {
        test.step = "alone"
        let (tunnel, index) = try test.connect(lane)
        guard LaterLocalNetwork.tunnelRoutes(try look(), tunnel: index) == [lan, other], try test.selected([198, 51, 100, 9]) == index else {
            throw test.end(.caseFailed, "routes-unexpected")
        }

        test.step = "network-came"
        let feths = try rootRouteSliceFethPair(lane.resources, caseName: test.name)
        guard zeovpn_lane_feth_address_id(feths[0].unit, feths[0].index, 1) == 0 else { throw test.end(.inconclusive, "address-not-set") }
        guard lane.report(0, where: { $0.installedRouteCount == 1 }) != nil else { throw test.end(.caseFailed, "route-not-taken-out") }
        // The system gets time to put its own route back.
        let settled = ContinuousClock.now.advanced(by: .seconds(15))
        while try test.selected([198, 51, 100, 9]) != feths[0].index, ContinuousClock.now < settled { Thread.sleep(forTimeInterval: 0.1) }
        let isSelected = try test.selected([198, 51, 100, 9]) == feths[0].index
        report(test.name, "measured", isSelected ? "kernel-uses-the-local-network" : "system-did-not-put-its-own-route-back")
        let reason = LaterLocalNetwork.reason(networkIsSelected: isSelected)
        guard let taken = lane.report(0, where: { $0.skipped == [.init(prefix: LaterLocalNetwork.prefix, reason: reason)] }),
              taken.installedRouteCount == 1, taken.failure == nil else { throw test.end(.caseFailed, "report-does-not-match-the-kernel") }
        // The report and the kernel are compared at every look.
        let steady = ContinuousClock.now.advanced(by: .seconds(10))
        repeat {
            guard try (test.selected([198, 51, 100, 9]) == feths[0].index) == isSelected else { throw test.end(.inconclusive, "kernel-changed-its-choice") }
            guard lane.participants[0].recorder.report(for: tunnel, until: .now)?.skipped == taken.skipped else {
                throw test.end(.caseFailed, "report-does-not-match-the-kernel")
            }
            guard LaterLocalNetwork.tunnelRoutes(try look(), tunnel: index) == [other], try test.selected([198, 51, 100, 9]) != index,
                  try test.selected([203, 0, 113, 9]) == index, if_nametoindex(tunnel) == index else {
                throw test.end(.caseFailed, "other-route-or-vpn-not-kept")
            }
            Thread.sleep(forTimeInterval: 0.1)
        } while ContinuousClock.now < steady
        try RootRouteSliceMultiEvidence.requireEngines(lane.root, [tunnel: []])

        test.step = "network-left"
        for feth in feths where if_nametoindex("feth\(feth.unit)") == feth.index { _ = zeovpn_lane_feth_clone(feth.unit, 0, feth.index) }
        let gone = ContinuousClock.now.advanced(by: .seconds(5))
        while feths.contains(where: { if_nametoindex("feth\($0.unit)") != 0 }), ContinuousClock.now < gone { Thread.sleep(forTimeInterval: 0.01) }
        guard feths.allSatisfy({ if_nametoindex("feth\($0.unit)") == 0 }) else { throw test.end(.inconclusive, "test-interface-remained") }
        guard let back = lane.report(0, where: { $0.installedRouteCount == 2 && $0.skipped.isEmpty }), back.failure == nil,
              LaterLocalNetwork.tunnelRoutes(try look(), tunnel: index) == [lan, other], try test.selected([198, 51, 100, 9]) == index else {
            throw test.end(.caseFailed, "route-not-put-back")
        }
        try test.leave(lane, baseline: baseline)
    }
    report(test.name, "pass", "route-taken-off-the-tunnel-and-put-back-vpn-and-other-route-kept-report-matches-the-kernel-baseline-restored")
}

/// `network-silent-vpn`: a VPN that is asked for a new connection, whose
/// gateway then does not answer. First the kernel's count of sent packets:
/// another program's datagrams count, and it is measured whether they do
/// while the VPN's program does not read. Then the agent asks for a new
/// connection as the app does. The gateway takes it and stays silent; after
/// two minutes the runner tries once more by itself, and a datagram sent into
/// the tunnel reaches the gateway. The same process, tunnel and routes stand all the time, and
/// nobody signs in: the gateway accepts only the first sign-in's cookie.
///
/// It says nothing about whether a real gateway still takes that cookie, how
/// the app decides that a VPN is frozen, or whether data comes back.
func rootRouteSliceSilentVPN(_ lane: RootRouteSliceMulti, cancellation: LaneCancellation) throws {
    let test = NetworkChangeCase("network-silent-vpn")
    let ranges = lane.participants[0].member.includes
    let baseline = try test.baseline()

    /// Bound to the tunnel: it never leaves by another interface.
    func send(_ text: String, through index: UInt32) throws {
        let descriptor = socket(AF_INET, SOCK_DGRAM, 0)
        guard descriptor >= 0 else { throw LaneMessageError.ioFailure }
        defer { Darwin.close(descriptor) }
        var bound = index
        guard setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &bound, socklen_t(MemoryLayout<UInt32>.size)) == 0 else { throw LaneMessageError.ioFailure }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(9).bigEndian
        address.sin_addr.s_addr = inet_addr("203.0.113.9")
        let bytes = Array(text.utf8)
        let count = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(descriptor, bytes, bytes.count, MSG_DONTWAIT, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard count == bytes.count else { throw LaneMessageError.ioFailure }
    }
    /// Whether the process is stopped, or runs, as the kernel says; false
    /// after 2 s, and for one that has ended.
    func waitUntil(_ pid: Int32, isStopped: Bool) -> Bool {
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        repeat {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_status != UInt32(SZOMB),
               (info.pbi_status == UInt32(SSTOP)) == isStopped { return true }
            Thread.sleep(forTimeInterval: 0.01)
        } while ContinuousClock.now < deadline
        return false
    }
    /// How much the count grew while this program sent its datagrams.
    func growth(_ index: UInt32) throws -> UInt64 {
        guard let before = InterfaceCounter.packets(interfaceIndex: index)?.sent else { throw test.end(.inconclusive, "count-unreadable") }
        for _ in 0..<TunnelCount.datagrams { try send("count", through: index) }
        Thread.sleep(forTimeInterval: 0.5)
        guard let after = InterfaceCounter.packets(interfaceIndex: index)?.sent, after >= before else { throw test.end(.inconclusive, "count-unreadable") }
        return after - before
    }

    try test.run {
        test.step = "connected"
        let (tunnel, index) = try test.connect(lane)
        let participant = lane.participants[0]
        guard let launch = participant.launch, let agent = participant.agent, let gateway = participant.gateway else { throw RouteSliceMultiFailure.setup }
        func requireSame() throws {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            // Each condition by name: one look decides, and the report says which.
            let relay = participant.relay
            let broken = [
                (lane.environment.processes.recordedExit(launch.pid) != nil, "program-ended"),
                (lane.environment.processes.inspect(launch.pid)?.executablePath != launch.path, "program-gone-or-another"),
                (if_nametoindex(tunnel) != index, "interface-gone-or-another"),
                (relay?.hasFailed != false, "relay-failed"),
                (relay?.terminalProgress != nil, "relay-ended"),
            ].filter(\.0).map(\.1)
            guard broken.isEmpty else {
                report(test.name, "measured", "vpn-lost-" + broken.joined(separator: "-and-"))
                report(test.name, "measured", "relay-" + (relay?.stateLabel ?? "none") + ",runtime-" + (relay?.runtimeFailureCause ?? "none"))
                throw test.end(.caseFailed, "vpn-did-not-stay")
            }
            guard LaterLocalNetwork.tunnelRoutes(try RootRouteSliceEvidence.routes(), tunnel: index) == ranges else {
                throw test.end(.caseFailed, "routes-did-not-stay")
            }
        }
        /// Waits for the gateway's next word and looks at the VPN meanwhile.
        func awaitWord(_ code: String, limit: Duration, each: () throws -> Void = {}) throws {
            let deadline = ContinuousClock.now.advanced(by: limit)
            while true {
                try requireSame()
                try each()
                let ready = zeovpn_lane_wait_readable(gateway.channel, 500)
                guard ready >= 0 else { throw LaneMessageError.ioFailure }
                if ready == 1 { return try waitForFixedProgress(descriptor: gateway.channel, code: code, lifetime: .seconds(5)) }
                guard ContinuousClock.now < deadline else { throw test.end(.caseFailed, "no-" + code) }
            }
        }

        test.step = "count"
        let running = try growth(index)
        report(test.name, "measured", "sent-\(TunnelCount.datagrams)-counted-\(running)-while-the-vpn-program-reads")
        guard TunnelCount.isPlausible(running) else { throw test.end(.caseFailed, "sent-packets-not-counted") }
        try requireSame()
        // The runner is this process's own unreaped child, so the number is its.
        guard Darwin.kill(launch.pid, SIGSTOP) == 0 else { throw test.end(.inconclusive, "program-not-stopped") }
        let stopped: UInt64
        do {
            defer { _ = Darwin.kill(launch.pid, SIGCONT) }
            guard waitUntil(launch.pid, isStopped: true) else { throw test.end(.inconclusive, "program-not-stopped") }
            stopped = try growth(index)
        }
        // Again, with its result: the one above also covers an early end.
        guard Darwin.kill(launch.pid, SIGCONT) == 0, waitUntil(launch.pid, isStopped: false) else { throw test.end(.caseFailed, "program-did-not-go-on") }
        report(test.name, "measured", "sent-\(TunnelCount.datagrams)-counted-\(stopped)-while-the-vpn-program-is-stopped")

        test.step = "asked"
        try agent.child.requestReconnect()
        try awaitWord("reconnect-held", limit: .seconds(30))
        let held = ContinuousClock.now
        test.step = "held"
        try awaitWord("tunnel-reconnected", limit: .seconds(160))
        let time = held.duration(to: .now)
        report(test.name, "measured", "second-connection-after-\(time.components.seconds)-seconds")
        guard FrozenVPNTiming.isRescue(after: time) else { throw test.end(.caseFailed, "second-connection-not-the-rescue") }

        test.step = "again"
        try awaitWord("marker-received", limit: .seconds(30)) { try send(FixtureFreezeMarker.text, through: index) }
        try requireSame()
        guard let up = lane.report(0, where: { $0.requestedReconnects == 1 }), up.installedRouteCount == 2, up.skipped.isEmpty,
              up.failure == nil else { throw test.end(.caseFailed, "report-unexpected") }
        try RootRouteSliceMultiEvidence.requireEngines(lane.root, [tunnel: []])
        try test.leave(lane, baseline: baseline)
    }
    report(test.name, "pass", "second-attempt-carried-sent-data-with-the-first-sign-in-same-process-tunnel-and-routes-baseline-restored")
}
#endif
