#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import SystemConfiguration

/// Measurement 13, stage 1: coexistence and healthy-path admission of the
/// host guard (203.0.113.53/32 reject on lo0) beside a tunnel-scoped host
/// route for the same server. Three fresh, bounded phases, each on its own
/// tunnel with its own publication lifetime and fresh nonces:
/// an unscoped tunnel route (the fixture baseline), the scoped route alone,
/// and the guard then the scoped route. Each phase publishes the plain
/// DNS-only entry only after its rows are verified, runs one UDP and one
/// TCP-grade seed, and removes its key (verified absent) before its tunnel is
/// retired or the next phase starts. The candidate's guard and route stay for
/// supervisor cleanup, which releases the guard only after the key is gone.
/// One attempt per phase; no retries. Admission establishes neither guard
/// selection after a failure nor confinement.
func rootNetworkSpikeCoexistence(_ c: RootNetworkSpikeCaseContext) throws {
    let channel = c.channel
    let prefix = NetworkSpikeRoutePrefix.secondServer
    let hostGuard = try RootNetworkSpikeGuard.identity(.secondServerHost)
    var fixtures: [NetworkSpikeInterfaceIdentity] = []
    var current: NetworkSpikeInterfaceIdentity?

    func paths(_ point: NetworkSpikeServerCoverContext.Point, variant: NetworkSpikeVariant) throws -> NetworkSpikeServerCoverContext {
        var report = zeovpn_lane_spike_cover_report()
        let indices = fixtures.map(\.index)
        let status = indices.withUnsafeBufferPointer { zeovpn_lane_spike_cover_inspect(prefix.nativeID, $0.baseAddress, UInt32($0.count), &report) }
        let covers = status == 0 && report.complete == 1
            ? try NetworkSpikeServerCovers(complete: true, fixtureUnscoped: report.fixture_unscoped, fixtureScoped: report.fixture_scoped,
                                           otherUnscoped: report.other_unscoped, otherScoped: report.other_scoped, unusable: report.unusable,
                                           fixtureLongest: report.fixture_longest == 255 ? nil : report.fixture_longest,
                                           otherLongest: report.other_longest == 255 ? nil : report.other_longest)
            : .unavailable
        func lookup(scope: UInt32) -> NetworkSpikeServerRoute {
            var index: UInt32 = 0
            if zeovpn_lane_spike_server_route_get(prefix.nativeID, scope, &index) == 0 {
                return indices.contains(index) ? .fixtureTunnel : .otherInterface
            }
            return errno == ESRCH ? .noRoute : .unavailable
        }
        let live = current.map { if_nametoindex($0.name) == $0.index } ?? false
        let context = NetworkSpikeServerCoverContext(variant: variant, point: point, covers: covers, unscoped: lookup(scope: 0),
                                                     scoped: live ? current.map { lookup(scope: $0.index) } : nil)
        try channel.note(context)
        return context
    }
    // Server and neighbour selection against the host guard: selection only;
    // neighbour reachability is left for stage 2.
    func selection(_ point: NetworkSpikeGuardContext.Point, variant: NetworkSpikeVariant) throws {
        func select(_ target: Int32) -> NetworkSpikeGuardSelection {
            var selection = zeovpn_lane_spike_selection()
            let status = zeovpn_lane_spike_guard_select(target, &selection), code = errno
            let d = selection.destination
            return .classify(lookupError: status == 0 ? nil : code, replyError: selection.error, valid: selection.valid == 1,
                             index: selection.index, flags: selection.flags, destination: [d.0, d.1, d.2, d.3],
                             prefixLength: selection.prefix_length, gatewayFamily: selection.gateway_family,
                             gatewayIndex: selection.gateway_index, guardIdentity: hostGuard, fixtures: fixtures.map(\.index))
        }
        try channel.note(NetworkSpikeGuardContext(variant: variant, point: point, guardState: .init(RootNetworkSpikeGuard.observe(hostGuard)),
                                                  server: select(0), neighbour: select(1)))
    }

    // One complete dump: every exact host row for the server by scope, with the
    // host guard's and the scoped route's states from the same read.
    func hostKeys(_ tunnel: NetworkSpikeInterfaceIdentity) -> NetworkSpikeHostKeys {
        var report = zeovpn_lane_spike_coexistence_report()
        let result = zeovpn_lane_spike_coexistence_inspect(tunnel.name, tunnel.index, hostGuard.loopbackIndex, &report)
        return .init(complete: result == 0 && report.complete == 1, unscoped: report.unscoped_host, tunnelScoped: report.tunnel_scoped_host,
                     otherScoped: report.other_scoped_host, clonesElsewhere: report.clones_elsewhere,
                     guardState: report.guard_state, routeState: report.route_state)
    }
    // A phase's tunnel is retired only when its interface is confirmed gone.
    func retire(_ tunnel: NetworkSpikeInterfaceIdentity) throws {
        guard try c.detach(tunnel) else { throw RootNetworkSpikeFailure.worker }
    }

    let store = try c.store()
    Thread.sleep(forTimeInterval: 0.2)
    _ = try c.lookup(.unmatched, variant: .physicalControl, seconds: 5)
    c.captureCovered = c.lastControlValid
    // The plain product entry: DNS entity only, unscoped, no trust marker.
    let config = try NetworkSpikeDNSConfiguration(server: .second, family: .ipv4, productShape: true)
    guard let observer = SCDynamicStoreCreate(nil, "spike-coexistence-reader" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }

    // One UDP seed (positive answer) and one TCP-grade seed (truncated, then
    // the engine's answer), each with a fresh nonce.
    func seeds(_ variant: NetworkSpikeVariant) throws
        -> (NetworkSpikeCoexistenceEvidence, NetworkSpikeCoexistenceEvidence, NetworkSpikeCoexistenceEvidence) {
        guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
        service.setMode(.positive)
        c.prerequisitesMet = true
        let udp = try c.lookup(variant: variant, seconds: 10)
        let udpReceipts = udp.fixtureReceiptCount > 0
        let udpSeed = NetworkSpikeCoexistenceEvidence.seed(valid: c.lastLookupValid, answered: udp.outcome == .secondAnswer && udpReceipts)
        let udpPath = NetworkSpikeCoexistenceEvidence.path(capture: c.lastCapture, receipts: udpReceipts)
        service.setMode(.truncated)
        c.prerequisitesMet = true
        let tcp = try c.lookup(variant: variant, seconds: 10)
        guard let capture = c.lastCapture else { throw RootNetworkSpikeFailure.worker }
        let (observation, disposition) = NetworkSpikeInterpretation.tcpAnswer(expected: .secondAnswer, outcome: tcp.outcome,
            fixture: c.lastFixture, capture: capture, prerequisites: c.lastLookupValid, captureCovered: c.captureCovered)
        try NetworkSpikeWorkerMessage.record(.init(caseID: c.request.caseID, method: c.request.method, confidence: .measured,
            disposition: disposition, observation: observation, macOSBuild: c.build, elapsedMilliseconds: c.lastElapsed,
            capture: capture, fixture: c.lastFixture, variant: variant)).frame().write(to: 3)
        let tcpPath = NetworkSpikeCoexistenceEvidence.path(capture: capture, receipts: c.lastFixture.udpQueries > 0)
        var tcpSeed: NetworkSpikeCoexistenceEvidence = disposition == .observed ? (observation == .tcpAnswered ? .passed : .failed) : .unavailable
        // Measured physical exposure is a failure even where the answer itself is inconclusive.
        if tcpPath == .failed { tcpSeed = .failed }
        let path: NetworkSpikeCoexistenceEvidence = [udpPath, tcpPath].contains(.failed) ? .failed
            : [udpPath, tcpPath].contains(.unavailable) ? .unavailable : .passed
        return (udpSeed, tcpSeed, path)
    }

    func phase(_ kind: NetworkSpikeCoexistencePhaseKind) throws -> NetworkSpikeCoexistencePhase {
        let variant = kind.variant
        // A fresh tunnel: the previous phase's tunnel and routes are already retired.
        let tunnel = try c.tunnel(server: .second, mode: .positive, routes: [], tcpAnswer: .positive)
        fixtures.append(tunnel); current = tunnel
        // Preflight from one complete dump: no row, usable or not, in the
        // unscoped host key (which the host guard would also occupy) or in the
        // new tunnel's scoped key.
        _ = try paths(.beforePublication, variant: variant)
        let clear = hostKeys(tunnel).preflightClear
        if kind == .scopedWithGuard { try selection(.beforeInstall, variant: variant) }
        guard clear == true else {
            try retire(tunnel)
            return .init(kind: kind, preflightClear: clear, writes: [], coexistenceVerified: nil, publicationRendered: nil,
                         udpSeed: .unavailable, tcpSeed: .unavailable, tunnelPath: .unavailable, captureCovered: c.captureCovered)
        }
        // Protection before publication: the guard first, then the route. A
        // write that does not end accepted stops the case with its typed failure.
        var writes: [NetworkSpikeCoexistenceWrite] = []
        if kind == .scopedWithGuard {
            _ = try RootNetworkSpikeGuard.add(hostGuard, channel: channel, phase: kind)
            writes.append(.accepted)
        }
        let route = try NetworkSpikeRouteIdentity(prefix: prefix, interface: tunnel,
                                                  scope: kind == .unscopedBaseline ? .unscoped : .interfaceScoped)
        let routeSequence = try RootNetworkSpikeRoutes.add(route, channel: channel, phase: kind == .unscopedBaseline ? nil : kind)
        writes.append(.accepted)
        // Both exact rows in one complete snapshot; nil when it could not be read.
        let coexistence: Bool? = kind == .scopedWithGuard ? hostKeys(tunnel).coexistence : nil
        _ = try paths(.beforeLookup, variant: variant)
        if kind == .scopedWithGuard { try selection(.healthy, variant: variant) }
        // Publish only after the rows are verified. An unverified candidate is
        // recorded without publication; its rows stay for supervisor cleanup.
        guard NetworkSpikeCoexistencePhase.mayPublish(kind, coexistence: coexistence) else {
            return .init(kind: kind, preflightClear: clear, writes: writes, coexistenceVerified: coexistence, publicationRendered: nil,
                         udpSeed: .unavailable, tcpSeed: .unavailable, tunnelPath: .unavailable, captureCovered: c.captureCovered)
        }
        let entry = try store.add(slot: 0, value: .dns(config), channel: channel)
        // Seeds are graded only once the entry is seen rendered; otherwise the
        // phase records it and is inconclusive.
        let rendered = try c.publication(config, variant: variant) > 0
        let (udpSeed, tcpSeed, path) = rendered ? try seeds(variant) : (.unavailable, .unavailable, .unavailable)
        _ = try paths(.afterLookup, variant: variant)
        if kind == .scopedWithGuard { try selection(.afterLookup, variant: variant) }
        // Unpublish, verified absent, before the tunnel is retired or the next phase starts.
        try store.remove(sequence: entry.0, identity: entry.1, channel: channel)
        guard RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: entry.1, session: observer) == .absent else {
            throw RootNetworkSpikeFailure.worker
        }
        try c.emit(.keyRemoved, method: .dynamicStore, variant: variant)
        if kind != .scopedWithGuard {
            try channel.remove(sequence: routeSequence, resource: .route(route)) {
                guard RootNetworkSpikeRoutes.remove(route), RootNetworkSpikeRoutes.observe(route) == .absent else {
                    throw RootNetworkSpikeFailure.worker
                }
            }
            try retire(tunnel)
        }
        return .init(kind: kind, preflightClear: clear, writes: writes, coexistenceVerified: coexistence,
                     publicationRendered: rendered, udpSeed: udpSeed, tcpSeed: tcpSeed, tunnelPath: path, captureCovered: c.captureCovered)
    }

    var results: [NetworkSpikeCoexistencePhase] = []
    for kind in NetworkSpikeCoexistencePhaseKind.allCases {
        let result = try phase(kind)
        results.append(result)
        try c.emit(result.outcome.observation, variant: kind.variant, disposition: result.outcome.disposition)
    }
    // bindBypass stays descriptive: res_query does not use the fixture resolver.
    guard c.request.method != .bindBypass else { return }
    let verdict = NetworkSpikeInterpretation.coexistence(baseline: results[0], candidate: results[2])
    try c.emit(verdict.observation, variant: .coexistenceVerdict, disposition: verdict.disposition)
}
#endif
