#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

// PRD #4's root cases for names that the user approves in the app: how such a
// case ends, and `names-approved`. Documentation addresses, a stand-in gateway.

/// How a names case ends for an error that came out of it.
enum NamesCaseOutcome {
    /// The case could not look: `inconclusive`. Anything else was wrong.
    static func grade(_ error: any Error) -> RouteSliceMultiFailure {
        switch error {
        case RootDNSFailure.store, RootDNSFailure.activation: .inconclusive
        case is RootDNSFailure: .caseFailed
        default: LeaveOutOutcome.grade(error)
        }
    }

    /// What a failed case ends with. A grade or an interruption says that
    /// nothing is left, so both need complete clean-ups and `look`, a second
    /// look that throws when it finds something.
    static func ending(_ error: any Error, isClean: Bool, look: () throws -> Void, isInterrupted: () -> Bool) -> any Error {
        // Neither an interruption nor a grade that came from elsewhere may
        // stand here: the lane's last record would claim a complete clean-up.
        func unproven(_ error: any Error) -> any Error {
            error is RootRunFailure || routeSliceCleanEnding(error) != nil ? RootDNSFailure.residue : error
        }
        guard isClean else { return unproven(error) }
        do { try look() } catch { return unproven(error) }
        return error is RootRunFailure || isInterrupted() ? RootRunFailure.interrupted : grade(error)
    }

    static func selfTest() throws {
        guard grade(RootDNSFailure.store) == .inconclusive, grade(RootDNSFailure.notConfigured) == .caseFailed,
              grade(RootDNSFailure.residue) == .caseFailed, grade(RouteSliceCaseFailure.unavailable) == .inconclusive,
              grade(RootJourneyFailure.engineTeardown) == .caseFailed else { throw GuardFailure.executableUnsafe }
        for (network, isFree) in [("192.0.2.0/26", false), ("192.0.2.48/28", false), ("192.0.2.56/29", false), ("192.0.2.64/26", true)] {
            guard let network = IPPrefix(rawValue: network), RootPilotBaseline.isRangeFree([network]) == isFree else { throw GuardFailure.executableUnsafe }
        }
        // The rendered resolver of the profile's own name and server.
        guard let server = IPAddressLiteral(rawValue: AuthAgentSetup.ownServer), let name = DNSDomain(rawValue: AuthAgentSetup.ownName) else {
            throw GuardFailure.executableUnsafe
        }
        let expected = try ResolverEntry(servers: [server], matchDomains: [name], interfaceName: nil)
        typealias Block = (domain: String, servers: [String])
        let own: Block = (AuthAgentSetup.ownName, [AuthAgentSetup.ownServer]), gateway: Block = (RootDNSFixture.domain, [RootDNSFixture.server])
        let cases: [(blocks: [Block], isRight: Bool)] = [
            ([own], true), ([], false), ([gateway], false), ([own, gateway], false), ([own, own], false),
            ([(own.domain, gateway.servers)], false), ([(own.domain, own.servers + gateway.servers)], false),
            ([own, ("other.test", gateway.servers)], false), ([own, ("other.test", own.servers)], false),
        ]
        for (blocks, isRight) in cases {
            var text = "DNS configuration\n"
            let other: Block = ("example.test", ["198.51.100.1"])
            for (index, block) in ([other] + blocks).enumerated() {
                text += "\nresolver #\(index + 1)\n  domain   : \(block.domain)\n"
                for (place, address) in block.servers.enumerated() { text += "  nameserver[\(place)] : \(address)\n" }
                text += "  flags    : Supplemental, Request A records\n  reach    : 0x00000002 (Reachable)\n"
            }
            guard case .success(let dump) = ResolverDump.parse(Array(text.utf8)),
                  RootPilotBaseline.isOwnRendered(.success(dump), expected, tunnel: 9) == isRight else { throw GuardFailure.executableUnsafe }
        }
        guard !RootPilotBaseline.isOwnRendered(.failure(.timedOut), expected, tunnel: 9) else { throw GuardFailure.executableUnsafe }
        func ends(_ error: any Error, clean: Bool = true, left: Bool = false, interrupted: Bool = false) -> String {
            laneFailureLabel(ending(error, isClean: clean, look: { if left { throw RootDNSFailure.residue } }, isInterrupted: { interrupted }))
        }
        let failed = RootDNSFailure.notConfigured, stop = RootRunFailure.interrupted
        guard ends(failed) == "RouteSliceMultiFailure.caseFailed", ends(RootDNSFailure.store) == "RouteSliceMultiFailure.inconclusive",
              ends(stop) == "RootRunFailure.interrupted", ends(failed, interrupted: true) == "RootRunFailure.interrupted",
              ends(failed, clean: false) == "RootDNSFailure.notConfigured", ends(failed, clean: false, interrupted: true) == "RootDNSFailure.notConfigured",
              ends(stop, clean: false) == "RootDNSFailure.residue", ends(failed, left: true) == "RootDNSFailure.residue",
              ends(stop, left: true) == "RootDNSFailure.residue", ends(failed, left: true, interrupted: true) == "RootDNSFailure.residue",
              routeSliceCleanEnding(RootDNSFailure.residue) == nil else { throw GuardFailure.executableUnsafe }
        // One that is graded already, with an unproven clean-up or from the look itself.
        for graded in [RouteSliceMultiFailure.caseFailed, .inconclusive, .exposed] {
            for ended in [ending(graded, isClean: false, look: {}, isInterrupted: { false }),
                          ending(failed, isClean: true, look: { throw graded }, isInterrupted: { false })] {
                guard laneFailureLabel(ended) == "RootDNSFailure.residue", routeSliceCleanEnding(ended) == nil else { throw GuardFailure.executableUnsafe }
            }
        }
    }
}

/// Runs one names case and gives its failure a grade of its own, but only
/// when every clean-up was complete at the first try and a second look finds
/// nothing left. Otherwise the error stays as it is, which says neither.
func rootRouteSliceNamesCase(_ name: String, owner: RootResources, cancellation: LaneCancellation,
                             _ body: (RootPilotBaseline) throws -> Void) throws {
    let baseline: RootPilotBaseline
    do {
        baseline = try RootPilotBaseline()
        try RootPilotBaseline.requireRangeFree()
    } catch {
        report(name, "inconclusive", "test-networks-in-use-or-unreadable")
        throw RouteSliceMultiFailure.inconclusive
    }
    do { try body(baseline) } catch {
        let ending = NamesCaseOutcome.ending(error, isClean: owner.history.isClean, look: baseline.requireGone,
                                             isInterrupted: { cancellation.isRequested })
        if let grade = ending as? RouteSliceMultiFailure, routeSliceCleanEnding(grade) != nil {
            report(name, grade == .inconclusive ? "inconclusive" : "fail", "stopped-" + laneFailureLabel(error))
        }
        throw ending
    }
}

extension RootPilotBaseline {
    /// No network that this Mac is attached to shares an address with the
    /// DNS server, its neighbour or the profile's own route: the helper then
    /// rightly leaves the route to that network.
    static func requireRangeFree() throws {
        guard let attached = SystemNetworkSnapshotReader().attachedSubnets(), isRangeFree(attached) else { throw rootDNSFailure(.baseline) }
    }

    static func isRangeFree(_ attached: [IPPrefix]) -> Bool { !attached.contains(where: RootDNSEvidence.ownRoute.overlaps) }

    /// The second look after a failed case, whose own files are gone: no key,
    /// guard, include or host route, and the network as before.
    func requireGone() throws {
        try RootDNSEvidence().requireAbsent(.residue)
        guard RootPilotEvidence.hostRows(try RootRouteSliceEvidence.routes()).isEmpty else { throw rootDNSFailure(.residue) }
        try requireNetworkBack(within: .seconds(5))
    }

    func requireNothingPublished() throws {
        let rows = try RootRouteSliceEvidence.routes()
        guard try evidence.helperKeys().isEmpty, RootPilotEvidence.hostRows(rows).isEmpty,
              !rows.contains(where: { $0.prefix == RootDNSEvidence.guardPrefix }) else { throw rootDNSFailure(.publication) }
    }

    /// Connected, with names that wait for the user's yes and nothing of them
    /// in place. Returns what the yes is to name. `ownOnly`: the profile leaves
    /// out the gateway's routes and has a route and a DNS server of its own.
    func requireHeld(_ recorder: RouteSliceStatusRecorder, interface: String, ownOnly: Bool = false) throws -> DNSProposalDigest {
        guard let held = recorder.report(for: interface, until: .now.advanced(by: .seconds(30)), where: { $0.dnsProposal != nil }),
              held.dns == .publicationHeld, held.dnsHold == .notApproved, let proposal = held.dnsProposal else {
            report("dns-step", "observed", recorder.diagnosis(for: interface))
            throw rootDNSFailure(.proposal)
        }
        try requireNothingPublished()
        if ownOnly { try requireOwnRouteAndServer(held, interface: interface) } else { try RootDNSEvidence.requireTunnelRoute(interface) }
        return proposal
    }

    /// The names in place came from the yes to exactly `proposal`, and nothing
    /// waits any more.
    func requireStarted(_ recorder: RouteSliceStatusRecorder, interface: String, by proposal: DNSProposalDigest) throws {
        guard recorder.report(for: interface, until: .now.advanced(by: .seconds(5)), where: {
            $0.dnsLastStart == .init(digest: proposal, end: .configured) && $0.dnsProposal == nil && $0.dnsHold == nil && $0.dns == .configured
        }) != nil else {
            report("dns-step", "observed", recorder.diagnosis(for: interface))
            throw rootDNSFailure(.wrongReason)
        }
    }

    /// The report says that the gateway's routes are not used and which route
    /// and DNS server the profile has, and the kernel has only that route.
    func requireOwnRouteAndServer(_ report: EngineNetworkReport, interface: String) throws {
        guard !report.usesGatewayRoutes, report.addedRoutes == [RootDNSEvidence.ownRoute],
              report.ownDNSServers.map(\.rawValue) == [AuthAgentSetup.ownServer] else { throw rootDNSFailure(.wrongReason) }
        try RootDNSEvidence.requireOwnRouteAlone(interface)
    }

    /// Configured with exactly the profile's own name, at its own DNS server
    /// and not the gateway's, with the guard and both host routes on the
    /// tunnel, and with the profile's own route still the only one.
    func requireOwnNameAndServer(_ recorder: RouteSliceStatusRecorder, interface: String, tunnel: UInt32) throws {
        guard let configured = recorder.report(for: interface, until: .now.advanced(by: .seconds(60)), where: { $0.dns == .configured }) else {
            report("dns-step", "observed", recorder.diagnosis(for: interface))
            throw rootDNSFailure(.notConfigured)
        }
        guard let server = IPAddressLiteral(rawValue: AuthAgentSetup.ownServer), let name = DNSDomain(rawValue: AuthAgentSetup.ownName) else {
            throw rootDNSFailure(.activation)
        }
        let expected = try ResolverEntry(servers: [server], matchDomains: [name], interfaceName: nil), keys = try evidence.helperKeys()
        guard keys.count == 1, let value = try evidence.value(keys[0]), ResolverEntry(storeValue: value) == expected else {
            throw rootDNSFailure(.keyMismatch)
        }
        guard (try RootRouteSliceEvidence.routes()).contains(where: { $0.prefix == RootDNSEvidence.guardPrefix }) else { throw rootDNSFailure(.guardMismatch) }
        guard RootPilotEvidence.standing(tunnel) else { throw rootDNSFailure(.hostRoute) }
        guard !configured.usesGatewayNames else { throw rootDNSFailure(.wrongReason) }
        // What macOS made of the entry, which may trail the store briefly.
        // One reader for the whole wait, so that no child of it is lost.
        let reader = ResolverRenderingReader.production(), deadline = ContinuousClock.now.advanced(by: .seconds(10))
        var isRendered = false
        repeat {
            isRendered = Self.isOwnRendered(reader.read(until: deadline), expected, tunnel: tunnel)
            if !isRendered { Thread.sleep(forTimeInterval: 0.25) }
        } while !isRendered && ContinuousClock.now < deadline
        let isReaped = RootDNSEvidence.reap(reader)
        guard isRendered else { throw rootDNSFailure(.publication) }
        guard isReaped else { throw rootDNSFailure(.residue) }
        // Again: the names may not have brought the gateway's route along.
        try requireOwnRouteAndServer(configured, interface: interface)
    }

    /// macOS has one resolver for the profile's own name, with its own server
    /// alone, and none that names the gateway's domain or server.
    static func isOwnRendered(_ read: Result<ResolverDump, ResolverRenderingReader.Failure>, _ expected: ResolverEntry, tunnel: UInt32) -> Bool {
        guard case .success(let dump) = read else { return false }
        return RootPilotWakeWatch.rendered(read, tunnel: tunnel, expected: expected) == .exact
            && !RootDNSEvidence.names(dump, RootDNSFixture.domain, or: RootDNSFixture.server)
    }
}

extension RootRouteSliceMultiCases {
    static let namesApproved = [RootRouteSliceMember(slot: 1, includes: [RootDNSFixture.include], tunnelAddress: "192.0.2.10", connections: 4)]
}

let rootRouteSliceNamesApprovedReason = "stored-yes-used-by-the-next-connection-taken-back-while-connected-not-used-after-it-and-own-name-route-and-server-used-alone"

/// `names-approved`: four connections, one after the other, through one helper
/// and one gateway. After each, its entry, guard, routes and tunnel must be
/// gone. The gateway and the stored approval stay on purpose until the end.
///
/// 1. Without an approval. The agent gives the yes, and the names come.
/// 2. The names are in place from the start, without a question. The agent
///    takes the approval back: the names go and stay away, the VPN stays.
/// 3. Nothing is published, and the VPN asks again.
/// 4. The profile leaves out the gateway's names and routes and has one of each
///    of its own, and a DNS server of its own: only its route is on the tunnel,
///    before and after the yes, and after the yes only its name is published,
///    at its server and not at the gateway's.
///
/// It reads the system's state, not whether a program's lookup was answered.
/// The helper is the same one throughout, so a restart of it is not shown.
func rootRouteSliceNamesApproved(_ lane: RootRouteSliceMulti, baseline: RootPilotBaseline, cancellation: LaneCancellation) throws {
    let name = "names-approved", participant = lane.participants[0]
    struct Connection {
        let interface: String, tunnel: UInt32, pid: Int32, uid: UInt32, identity: EngineProcessIdentity
        let agent: LaneChild, recorder: RouteSliceStatusRecorder
    }
    func connect(_ step: String, _ adjust: @escaping (inout AuthAgentSetup) -> Void = { _ in }) throws -> Connection {
        guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
        report(name + "-step", "observed", step)
        participant.adjustAgent = adjust
        let interface = try lane.connect(0), tunnel = if_nametoindex(interface)
        guard tunnel != 0, let launch = participant.launch, let agent = participant.agent,
              let process = POSIXEngineProcesses().inspect(launch.pid), process.realUID == launch.uid else { throw rootDNSFailure(.tunnelLost) }
        return Connection(interface: interface, tunnel: tunnel, pid: launch.pid, uid: launch.uid, identity: process.identity,
                          agent: agent.child, recorder: participant.recorder)
    }
    func configured(_ up: Connection) throws -> RootDNSPublication {
        let found = try baseline.requireConfigured(up.recorder, root: lane.root, interface: up.interface, pid: up.pid, uid: up.uid)
        guard found.tunnel == up.tunnel else { throw rootDNSFailure(.tunnelLost) }
        return found.publication
    }
    func leave(_ up: Connection) throws {
        guard if_nametoindex(up.interface) == up.tunnel, POSIXEngineProcesses().inspect(up.pid)?.identity == up.identity else {
            throw rootDNSFailure(.tunnelLost)
        }
        try lane.disconnect(0)
        try lane.requireAllGone()
        try baseline.requireRestored(lane.root, .residue)
    }

    let first = try connect("first-yes") { $0.approveOnSignal = true }
    let asked = try baseline.requireHeld(first.recorder, interface: first.interface)
    try first.agent.requestApproval()
    _ = try configured(first)
    try baseline.requireStarted(first.recorder, interface: first.interface, by: asked)
    try leave(first)

    let second = try connect("stored-yes") { $0.takeBackOnSignal = true }
    let publication = try configured(second)
    // Nobody was asked, and nothing started later than the connection itself.
    guard let stored = second.recorder.latest(for: second.interface)?.report, stored.dnsProposal == nil, stored.dnsHold == nil,
          stored.dnsLastStart == nil else { throw rootDNSFailure(.wrongReason) }
    let start = ContinuousClock.now
    try second.agent.requestTakeBack()
    try baseline.requireWithdrawn(name + "-taken-back", from: start, second.recorder, publication: publication, tunnel: second.tunnel,
                                  reason: .activationRevoked, root: lane.root, interface: second.interface, pid: second.pid, uid: second.uid)
    try leave(second)

    let third = try connect("after-taking-back")
    _ = try baseline.requireHeld(third.recorder, interface: third.interface)
    let deadline = ContinuousClock.now.advanced(by: .seconds(3))
    repeat {
        guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
        try baseline.requireNothingPublished()
        Thread.sleep(forTimeInterval: 0.1)
    } while ContinuousClock.now < deadline
    try leave(third)

    let fourth = try connect("own-name-route-and-server") {
        $0.approveOnSignal = true; $0.ownNameOnly = true; $0.ownRouteOnly = true; $0.ownServerOnly = true
    }
    let own = try baseline.requireHeld(fourth.recorder, interface: fourth.interface, ownOnly: true)
    try fourth.agent.requestApproval()
    try baseline.requireOwnNameAndServer(fourth.recorder, interface: fourth.interface, tunnel: fourth.tunnel)
    try baseline.requireStarted(fourth.recorder, interface: fourth.interface, by: own)
    try leave(fourth)
}
#endif
