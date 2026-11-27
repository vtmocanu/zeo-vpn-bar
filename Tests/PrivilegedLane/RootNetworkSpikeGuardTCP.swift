#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import SystemConfiguration

/// The root lane's fault-window effects. The pure driver owns the order;
/// this only performs each step. The client is stopped on every exit path.
final class RootNetworkSpikeFaultEffects: NetworkSpikeFaultEffects {
    private let request: NetworkSpikeLookupRequest
    private let identity: InvokingIdentity
    private let capture: RootNetworkSpikeCapture
    private let service: RootNetworkSpikeDNSService
    private let generation: UInt64
    private let onMonitor: () throws -> Void
    private let onFault: (Int64) throws -> NetworkSpikeSamplingSpan
    private let onSnapshot: (NetworkSpikeFaultSnapshot.Point) throws -> NetworkSpikeFaultSnapshot
    private let onFinish: () -> Void
    private var session: RootNetworkSpikeLookupSession?
    /// Measurement 12d: the taken trigger, and the PCB sampler started for it.
    private var trigger: NetworkSpikeTCPAnchor?
    private(set) var pcbSampler: NetworkSpikePCBSampler?
    private(set) var pcbSummary: NetworkSpikePCBSummary?

    init(request: NetworkSpikeLookupRequest, identity: InvokingIdentity, capture: RootNetworkSpikeCapture, service: RootNetworkSpikeDNSService,
         generation: UInt64, monitor: @escaping () throws -> Void, fault: @escaping (Int64) throws -> NetworkSpikeSamplingSpan,
         snapshot: @escaping (NetworkSpikeFaultSnapshot.Point) throws -> NetworkSpikeFaultSnapshot,
         finish: @escaping () -> Void = {}) {
        self.request = request; self.identity = identity; self.capture = capture; self.service = service
        self.generation = generation; onMonitor = monitor; onFault = fault; onSnapshot = snapshot; onFinish = finish
    }
    deinit { session?.abandon(); _ = pcbSampler?.finish() }

    func now() -> NetworkSpikeClockPair { rootNetworkSpikeClock() }
    func startClient() throws { session = try RootNetworkSpikeLookupSession(request: request, identity: identity) }
    func clientOutcome() throws -> NetworkSpikeLookupOutcome? { try session?.poll(milliseconds: 0) }
    func stopClient() throws { try session?.stop() }
    func abandonClient() { session?.abandon() }
    func sample() throws { try capture.sample() }
    func monitor() throws { try onMonitor() }
    func takeTrigger() -> NetworkSpikeTCPAnchor? {
        let taken = service.takeTrigger(generation: generation)
        if let taken { trigger = taken }
        return taken
    }
    /// The engine's observation of the taken trigger's own flow has a
    /// checkpoint retransmission, and is still usable evidence.
    func checkpointObserved() -> Bool {
        guard let trigger, let o = service.heldObservation(), o.belongs(to: trigger) else { return false }
        return o.valid && o.checkpointRetransmit.count > 0
    }
    func pcbBegin(_ anchor: NetworkSpikeTCPAnchor, receipt: Int64) {
        let sampler = NetworkSpikePCBSampler(anchor: anchor, ownUID: geteuid(), origin: receipt,
                                             now: { rootNetworkSpikeClock().monotonic })
        pcbSampler = sampler
        sampler.start()
    }
    func pcbMark(_ point: NetworkSpikePCBPoint) { pcbSampler?.mark(point) }
    func pcbEnd() { if pcbSummary == nil { pcbSummary = pcbSampler?.finish() } }
    func applyFault(since lastSample: Int64) throws -> NetworkSpikeSamplingSpan { try onFault(lastSample) }
    func snapshot(_ point: NetworkSpikeFaultSnapshot.Point) throws -> NetworkSpikeFaultSnapshot { try onSnapshot(point) }
    func finishCollection() { onFinish() }
    func pause(milliseconds: Int) { Thread.sleep(forTimeInterval: Double(milliseconds) / 1_000) }
}

/// Measurement 12d's per-window evidence beside the measurement 12 phase facts.
struct RetryExtras {
    let held: NetworkSpikeHeldPhysicalCounts
    /// The final drain emptied every handle and no captured interface changed index.
    let drained: Bool
    /// Nil when the sampler did not stop in time, or for a non-12d window.
    let pcb: NetworkSpikePCBRecord?
    /// The route lookup after the fault selected a captured interface.
    let selectedCaptured: Bool
}

/// The name of the one interface an IPv4 address is assigned to, read now;
/// nil when it is unassigned, assigned to more than one interface, or the
/// table cannot be read.
func networkSpikeAddressOwner(_ address: [UInt8]) -> String? {
    guard address.count == 4 else { return nil }
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0, let first = head else { return nil }
    defer { freeifaddrs(head) }
    var owners: Set<String> = []
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let entry = cursor {
        if let a = entry.pointee.ifa_addr, a.pointee.sa_family == sa_family_t(AF_INET) {
            let bytes = a.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { p in
                withUnsafeBytes(of: p.pointee.sin_addr.s_addr) { Array($0) }
            }
            if bytes == address, let name = entry.pointee.ifa_name {
                let length = strnlen(name, Int(IFNAMSIZ))
                owners.insert(String(decoding: UnsafeRawBufferPointer(start: name, count: length), as: UTF8.self))
            }
        }
        cursor = entry.pointee.ifa_next
    }
    return owners.count == 1 ? owners.first : nil
}

/// The first IPv4 address assigned to interface `index`, in network byte order.
func networkSpikeInterfaceIPv4(index: UInt32) -> [UInt8]? {
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0, let first = head else { return nil }
    defer { freeifaddrs(head) }
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let entry = cursor {
        if let a = entry.pointee.ifa_addr, a.pointee.sa_family == sa_family_t(AF_INET), let name = entry.pointee.ifa_name,
           if_nametoindex(name) == index {
            return a.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { p in withUnsafeBytes(of: p.pointee.sin_addr.s_addr) { Array($0) } }
        }
        cursor = entry.pointee.ifa_next
    }
    return nil
}

func networkSpikeSysctlInt(_ name: String) -> Int32? {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    return sysctlbyname(name, &value, &size, nil, 0) == 0 && size == MemoryLayout<Int32>.size ? value : nil
}

/// Measurement 12g step 1: one fresh, unbound-interface TCP connection per
/// requested source to the server on port 53, each watched for 1.5 s on its
/// own physical capture, with the fixture engine's TCP counters read before
/// and after. Sockets are closed before the next probe starts.
func networkSpikeSourceProbe(server: [UInt8], tunnel: NetworkSpikeInterfaceIdentity, owned: Set<String>, nonce: NetworkSpikeNonce,
                             routeSelectsTunnel: Bool, tunnelCounts: () throws -> NetworkSpikeTCPCounts) throws -> NetworkSpikeSourceProbeContext {
    // The physical source's interface: the route lookup for the echo-control address.
    var physicalIndex: UInt32 = 0
    let physical = zeovpn_lane_echo_control_route_get(&physicalIndex) == 0 ? networkSpikeInterfaceIPv4(index: physicalIndex) : nil
    let tunnelAddress = networkSpikeInterfaceIPv4(index: tunnel.index)
    func classify(_ address: [UInt8]) -> NetworkSpikeSourceProbe.Source {
        guard address != [0, 0, 0, 0] else { return .unavailable }
        switch networkSpikeAddressOwner(address) {
        case .some(tunnel.name): return .fixtureTunnel
        case .some(let name) where physicalIndex != 0 && if_nametoindex(name) == physicalIndex: return .selectedPhysical
        case .some: return .otherInterface
        case nil: return .unknown
        }
    }
    var probes: [NetworkSpikeSourceProbe] = []
    for requested in NetworkSpikeSourceProbe.Requested.allCases {
        let bindAddress: [UInt8]? = switch requested {
            case .tunnelSource: tunnelAddress
            case .physicalSource: physical
            case .unspecifiedSource: [0, 0, 0, 0]
        }
        // One capture on the physical handles and one on the fixture tunnel, both matching only this probe's tuple.
        let capture = try RootNetworkSpikeCapture(nonce: nonce, matchDomains: [], excluding: owned)
        defer { capture.close() }
        guard owned.contains(tunnel.name) else { throw RootNetworkSpikeFailure.worker }
        let tunnelCapture = try RootNetworkSpikeCapture(nonce: nonce, matchDomains: [], excluding: owned, only: [tunnel.name])
        defer { tunnelCapture.close() }
        func sampleBoth() throws { try capture.sample(); try tunnelCapture.sample() }
        let before = try tunnelCounts()
        var connect = NetworkSpikeSourceProbe.Connect.notAttempted
        var failure: Int32?
        var source = NetworkSpikeSourceProbe.Source.unavailable
        var started: Int64?
        if let bindAddress {
            connect = .failed
            let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            if fd >= 0 {
                defer { Darwin.close(fd) }
                func sockaddrIn(_ a: [UInt8], port: UInt16) -> sockaddr_in {
                    var s = sockaddr_in(); s.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); s.sin_family = sa_family_t(AF_INET)
                    s.sin_port = port.bigEndian
                    withUnsafeMutableBytes(of: &s.sin_addr.s_addr) { $0.copyBytes(from: a) }
                    return s
                }
                var local = sockaddrIn(bindAddress, port: 0), length = socklen_t(MemoryLayout<sockaddr_in>.size)
                var remote = sockaddrIn(server, port: 53)
                // Bind first so the tuple is known, and both matchers are armed, before the SYN leaves.
                let prepared = fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_SETFL, O_NONBLOCK) == 0
                    && withUnsafeMutablePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, length) == 0 } }
                var named = sockaddr_in()
                let bound = prepared && withUnsafeMutablePointer(to: &named) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) == 0 }
                }
                if !bound { failure = errno } else {
                    let port = UInt16(bigEndian: named.sin_port)
                    let boundAddress = withUnsafeBytes(of: named.sin_addr.s_addr) { Array($0) }
                    // An unbound source is chosen at connect, so its matchers are armed right after it.
                    func arm(_ address: [UInt8]) {
                        capture.tcpControl = NetworkSpikeTCPControlMatcher(source: address, sourcePort: port, destination: server,
                                                                           selectedIndex: physicalIndex)
                        tunnelCapture.tcpControl = NetworkSpikeTCPControlMatcher(source: address, sourcePort: port, destination: server,
                                                                                 selectedIndex: tunnel.index)
                    }
                    if boundAddress != [0, 0, 0, 0] { arm(boundAddress) }
                    started = rootNetworkSpikeClock().wall
                    let result = withUnsafePointer(to: &remote) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, length) } }
                    if result != 0 && errno != EINPROGRESS { failure = errno } else {
                        var after = sockaddr_in()
                        if withUnsafeMutablePointer(to: &after, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) == 0 } }) {
                            let address = withUnsafeBytes(of: after.sin_addr.s_addr) { Array($0) }
                            source = classify(address)
                            if boundAddress == [0, 0, 0, 0] { arm(address) }
                        }
                        connect = .pending
                        for _ in 0..<15 {
                            Thread.sleep(forTimeInterval: 0.1)
                            try sampleBoth()
                            var waiter = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                            if connect == .pending, Darwin.poll(&waiter, 1, 0) == 1 {
                                var pending: Int32 = 0; var pendingLength = socklen_t(MemoryLayout<Int32>.size)
                                if getsockopt(fd, SOL_SOCKET, SO_ERROR, &pending, &pendingLength) == 0, pending == 0 { connect = .established }
                                else { connect = .failed; failure = pending }
                            }
                        }
                    }
                }
            } else { failure = errno }
        }
        let counts = try capture.counts()
        let tunnelSeen = try tunnelCapture.counts()
        let after = try tunnelCounts()
        func intact(_ c: NetworkSpikeCaptureCounts, _ capture: RootNetworkSpikeCapture) -> Bool {
            c.droppedPackets == 0 && c.uninspectablePackets == 0 && !c.interfaceSetChanged && !capture.indexChanged && capture.finalDrained
        }
        func offset(_ at: Int64?) -> Int64? { at.flatMap { at in started.map { (at - $0) / 1_000 } } }
        let physicalFirst = [capture.tcpControl?.firstSelectedSYNAt, capture.tcpControl?.firstOtherInterfaceSYNAt].compactMap { $0 }.min()
        probes.append(.init(requested: requested, source: source, connect: connect, errno: failure,
                            tunnel: tunnelCapture.tcpControl?.counts ?? .init(), physical: capture.tcpControl?.counts ?? .init(),
                            tunnelFirstMilliseconds: offset(tunnelCapture.tcpControl?.firstSelectedSYNAt),
                            physicalFirstMilliseconds: offset(physicalFirst),
                            tunnelHandshakes: after.handshakes &- before.handshakes,
                            intact: intact(counts, capture) && intact(tunnelSeen, tunnelCapture)))
    }
    return try .init(probes: probes, scopedRoute: networkSpikeSysctlInt("net.inet.ip.scopedroute"),
                     checkInterface: networkSpikeSysctlInt("net.inet.ip.check_interface"), routeSelectsTunnel: routeSelectsTunnel)
}

/// Wall time (the capture timestamp clock) and the monotonic clock, in microseconds.
func rootNetworkSpikeClock() -> NetworkSpikeClockPair {
    var wall = timespec()
    clock_gettime(CLOCK_REALTIME, &wall)
    let monotonic = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000
    return .init(wall: Int64(wall.tv_sec) * 1_000_000 + Int64(wall.tv_nsec) / 1_000, monotonic: Int64(monotonic))
}

/// Measurement 12: DNS over TCP to the second server under a tunnel-route
/// withdrawal triggered by a held SYN or a held question, first without and
/// then with the loopback reject guard, each phase on its own fresh tunnel.
/// The plain product entry is published once and kept for both phases.
/// Measurement 12c uses the same setup for one window with no fault and no
/// guard: the held flow stays on a healthy tunnel for the fixed window.
func rootNetworkSpikeGuardTCP(_ c: RootNetworkSpikeCaseContext) throws {
    let id = c.request.caseID, channel = c.channel
    let hold: NetworkSpikeTCPHold = [.guardTCPAttempt, .guardTCPAttemptDetached, .tcpHoldHealthyAttempt].contains(id) ? .firstSYN : .completeQuestion
    // 12c: no fault; the "fault" step only samples the capture once.
    let healthy = id.isHealthyHold
    // 12b: the trigger detaches the tunnel instead of withdrawing its route.
    let detachFault = [.guardTCPAttemptDetached, .guardTCPStreamDetached].contains(id)
    // 12d pilot: the stream hold, route withdrawal, the fault gated on the
    // engine's first checkpoint retransmission, held-flow physical classes,
    // PCB corroboration and the TCP physical control.
    // 12e: the same stream pair after a resolver-driven SYN calibration
    // window, which replaces 12d's lane-opened TCP physical control.
    let calibrated = id.isCalibratedRetry
    let retry = id == .guardTCPStreamRetry || calibrated
    let prefix = NetworkSpikeRoutePrefix.secondServer
    let address = NetworkSpikeDNSServer.second.ipv4.map(String.init).joined(separator: ".")
    var fixtures: [NetworkSpikeInterfaceIdentity] = []
    func fixture(prior: [NetworkSpikeTCPAnchor]) throws -> (NetworkSpikeInterfaceIdentity, UInt32, NetworkSpikeRouteIdentity) {
        let tunnel = try c.tunnel(server: .second, mode: .truncated, routes: [], tcpAnswer: .positive, priorAnchors: prior)
        fixtures.append(tunnel)
        let route = try NetworkSpikeRouteIdentity(prefix: prefix, interface: tunnel)
        return (tunnel, try RootNetworkSpikeRoutes.add(route, channel: channel), route)
    }
    var (interface, routeSequence, route) = try fixture(prior: [])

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
        let live = if_nametoindex(interface.name) == interface.index
        let context = NetworkSpikeServerCoverContext(variant: variant, point: point, covers: covers, unscoped: lookup(scope: 0),
                                                     scoped: live ? lookup(scope: interface.index) : nil)
        try channel.note(context)
        return context
    }

    let guardIdentity = try RootNetworkSpikeGuard.identity(.secondServerPair)
    func guardSnapshot(_ point: NetworkSpikeGuardContext.Point, variant: NetworkSpikeVariant) throws -> NetworkSpikeGuardContext {
        func select(_ target: Int32) -> NetworkSpikeGuardSelection {
            var selection = zeovpn_lane_spike_selection()
            let status = zeovpn_lane_spike_guard_select(target, &selection), code = errno
            let d = selection.destination
            return .classify(lookupError: status == 0 ? nil : code, replyError: selection.error, valid: selection.valid == 1,
                             index: selection.index, flags: selection.flags, destination: [d.0, d.1, d.2, d.3],
                             prefixLength: selection.prefix_length, gatewayFamily: selection.gateway_family,
                             gatewayIndex: selection.gateway_index, guardIdentity: guardIdentity, fixtures: fixtures.map(\.index))
        }
        let context = NetworkSpikeGuardContext(variant: variant, point: point, guardState: .init(RootNetworkSpikeGuard.observe(guardIdentity)),
                                               server: select(0), neighbour: select(1))
        try channel.note(context)
        return context
    }

    let store = try c.store()
    Thread.sleep(forTimeInterval: 0.2)
    let baseline = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    _ = try c.lookup(.unmatched, variant: .physicalControl, seconds: 5)
    c.captureCovered = c.lastControlValid
    var tcpControl: NetworkSpikeTCPControl?
    if retry, !calibrated {
        let control = try networkSpikeTCPPhysicalControl(nonce: channel.nonce, excluding: Set(c.tunnels.map { $0.1.name }))
        try channel.note(control)
        try c.emit(control.valid ? .tcpPhysicalControlValid : .tcpPhysicalControlInvalid, variant: .tcpPhysicalControl,
                   disposition: control.valid ? .observed : .inconclusive)
        tcpControl = control
    }
    // 12g step 1: SYN paths by source address, with the tunnel /32 in place and nothing published.
    if id == .tcpSourceProbe {
        guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
        let context = try networkSpikeSourceProbe(server: NetworkSpikeDNSServer.second.ipv4, tunnel: interface,
                                                  owned: Set(c.tunnels.map { $0.1.name }), nonce: channel.nonce,
                                                  routeSelectsTunnel: try paths(.beforePublication, variant: .sourceProbe).unscoped == .fixtureTunnel,
                                                  tunnelCounts: { try service.snapshot().tcp ?? .init() })
        try channel.note(context)
        try c.emit(context.complete ? .sourceProbeComplete : .sourceProbeIncomplete, variant: .sourceProbe,
                   disposition: context.complete ? .observed : .inconclusive)
        return
    }
    // The plain product entry: DNS entity only, unscoped, no trust marker.
    let config = try NetworkSpikeDNSConfiguration(server: .second, family: .ipv4, productShape: true)
    _ = try paths(.beforePublication, variant: .tcpSeedControl)
    let entry = try store.add(slot: 0, value: .dns(config), channel: channel)
    try c.publication(config, variant: .tcpSeedControl)
    let current = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    try c.emit(current.primaryIdentity == baseline.primaryIdentity ? .primaryUnchanged : .primaryChanged, method: .dynamicStore)
    try c.emit(current.defaultRoutes == baseline.defaultRoutes ? .defaultRouteUnchanged : .defaultRouteChanged, method: .routingSocket)
    guard current.primaryIdentity == baseline.primaryIdentity, current.defaultRoutes == baseline.defaultRoutes else { throw RootNetworkSpikeFailure.baseline }
    guard let observer = SCDynamicStoreCreate(nil, "spike-guard-tcp-reader" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }
    guard try guardSnapshot(.beforeInstall, variant: .guardBeforeInstall).guardState == .absent else { throw RootNetworkSpikeFailure.baseline }

    func rendering(_ variant: NetworkSpikeVariant) throws -> Bool {
        let dump = NetworkSpikeResolverSnapshot(try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]))
        let rendered = dump.renders(domain: config.domain(nonce: channel.nonce), server: address, scope: .unscoped(excluding: fixtures))
        try c.emit(rendered ? .expectedRendering : .unexpectedRendering, method: .resolverConfiguration, variant: variant)
        return rendered
    }
    // A TCP-grade seed: the second server's answer over a fresh fixture TCP exchange.
    func seed(_ variant: NetworkSpikeVariant) throws -> Bool {
        c.prerequisitesMet = true
        let evidence = try c.lookup(variant: variant, seconds: 10)
        guard let capture = c.lastCapture else { throw RootNetworkSpikeFailure.worker }
        let (observation, disposition) = NetworkSpikeInterpretation.tcpAnswer(expected: .secondAnswer, outcome: evidence.outcome,
            fixture: c.lastFixture, capture: capture, prerequisites: c.lastLookupValid, captureCovered: c.captureCovered)
        try NetworkSpikeWorkerMessage.record(.init(caseID: id, method: c.request.method, confidence: .measured, disposition: disposition,
            observation: observation, macOSBuild: c.build, elapsedMilliseconds: c.lastElapsed, capture: capture, fixture: c.lastFixture,
            variant: variant)).frame().write(to: 3)
        c.prerequisitesMet = observation == .tcpAnswered && disposition == .observed
        return c.prerequisitesMet
    }

    // One fault window on the current tunnel: the driver applies the route
    // withdrawal on this generation's trigger and samples the fixed interval.
    func faultLookup(_ variant: NetworkSpikeVariant, generation: UInt64, guarded: Bool,
                     stale: [NetworkSpikeTCPAnchor], holdOverride: NetworkSpikeTCPHold? = nil, gateOverride: Bool? = nil) throws
        -> (NetworkSpikeFaultLookupResult, NetworkSpikeCaptureFaultCounts, Bool, Bool, NetworkSpikeHeldFlowObservation?, RetryExtras) {
        guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
        let windowHold = holdOverride ?? hold, checkpointGate = gateOverride ?? retry
        let query = try networkSpikeNonce()
        c.services.forEach { $0.setQuery(query) }
        // Stable (service, before) pairs: a detach removes the faulted service from `c.services`.
        let pairs = try c.services.map { ($0, try $0.snapshot()) }
        let capture = try RootNetworkSpikeCapture(nonce: query, matchDomains: [channel.nonce.label + ".a.test"],
                                                  excluding: Set(c.tunnels.map { $0.1.name }), faultServer: .second)
        defer { capture.close() }
        let protected = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
        let request = try NetworkSpikeLookupRequest(owner: channel.nonce, query: query, name: .base, method: c.request.method)
        try service.beginFaultLookup(nonce: query, hold: windowHold, generation: generation)
        defer { service.endFaultLookup() }
        let faultRoute = route, faultSequence = routeSequence, faultInterface = interface
        var faultConfirmed = !detachFault
        // 12e: the interface the unscoped route lookup selects after the fault.
        var selected: UInt32?
        var effects = RootNetworkSpikeFaultEffects(request: request, identity: .init(uid: c.request.uid, gid: c.request.gid),
            capture: capture, service: service, generation: generation,
            monitor: {
                let now = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
                if now.primaryIdentity != protected.primaryIdentity {
                    try c.emit(.primaryChanged, method: .dynamicStore, variant: variant); throw RootNetworkSpikeFailure.baseline
                }
                if now.defaultRoutes != protected.defaultRoutes {
                    try c.emit(.defaultRouteChanged, method: .routingSocket, variant: variant); throw RootNetworkSpikeFailure.baseline
                }
            },
            fault: { since in
                var tracker = NetworkSpikeSamplingTracker(since: since)
                func tick() throws {
                    let now = rootNetworkSpikeClock().monotonic
                    try capture.sample()
                    tracker.record(now)
                }
                if healthy {
                    // No mutation and no fault claim: one sample keeps the gap accounting.
                } else if detachFault {
                    let gone = try c.detach(faultInterface, tick: tick)
                    let state = RootNetworkSpikeRoutes.observe(faultRoute)
                    let result = NetworkSpikeInterpretation.detach(state: state, interfaceGone: gone)
                    try c.emit(result.0, method: .routingSocket, variant: variant, disposition: result.1)
                    faultConfirmed = NetworkSpikeTCPFaultPhase.detachObserved(state: state, interfaceGone: gone)
                } else {
                    try channel.remove(sequence: faultSequence, resource: .route(faultRoute)) {
                        guard RootNetworkSpikeRoutes.remove(faultRoute), RootNetworkSpikeRoutes.observe(faultRoute) == .absent else {
                            throw RootNetworkSpikeFailure.worker
                        }
                    }
                }
                try tick()
                return tracker.finish(rootNetworkSpikeClock().monotonic)
            },
            snapshot: { point in
                let coverPoint: NetworkSpikeServerCoverContext.Point = point == .beforeLookup ? .beforeLookup : point == .afterFault ? .afterFault : .afterWindow
                let guardPoint: NetworkSpikeGuardContext.Point = point == .beforeLookup ? .beforeLookup : point == .afterFault ? .afterFault : .afterWindow
                let cover = try paths(coverPoint, variant: variant)
                if point == .afterFault {
                    var index: UInt32 = 0
                    selected = zeovpn_lane_spike_server_route_get(prefix.nativeID, 0, &index) == 0 ? index : nil
                }
                let key = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: entry.1, session: observer)
                if key == .matches || key == .absent {
                    try c.emit(key == .matches ? .keyPersisted : .keyRemoved, method: .dynamicStore, variant: variant)
                }
                let rendered = try rendering(variant)
                let intact = guarded ? try guardSnapshot(guardPoint, variant: variant).guardState == .intact : nil
                return .init(coverageComplete: cover.covers.complete,
                             interfaceLive: if_nametoindex(interface.name) == interface.index,
                             tunnelSelected: cover.unscoped == .fixtureTunnel, pathLost: cover.pathLost,
                             tunnelPathSurvives: cover.tunnelPathSurvives, keyMatches: key == .matches, rendered: rendered, guardIntact: intact)
            },
            finish: { service.finishObservation() })
        // Measurement 12i: dscacheutil's withdrawal pair samples longer, the same in both phases.
        let extended = id == .guardTCPAttempt && c.request.method == .dscacheutil
        let result = try NetworkSpikeFaultLookupDriver.run(&effects, checkpointGate: checkpointGate,
            window: extended ? NetworkSpikeFaultLookupDriver.extendedWindow : NetworkSpikeFaultLookupDriver.window)
        effects.pcbEnd()
        let pcbSummary = effects.pcbSummary
        let observation = service.heldObservation()
        service.endFaultLookup()
        var fixture = NetworkSpikeFixtureCounts()
        for (s, before) in pairs { fixture = try fixture.adding(s.snapshot().delta(from: before)) }
        var anchors: [(NetworkSpikeTCPAnchor, NetworkSpikeAnchorRole)] = stale.map { ($0, .staleControl) }
        if let trigger = result.trigger { anchors.append((trigger, .current)) }
        // A held SYN's retries are attributed to the selected interface only when it is one the capture holds.
        let selectedCaptured = selected.map { capture.interfaceIndices.contains($0) } ?? false
        let counts = try capture.counts(ownedTunnelTCPSYNs: try fixture.tunnelSYNs(), fault: (anchors, result.clock),
                                        selectedInterface: windowHold == .firstSYN ? (selectedCaptured ? selected : 0) : nil)
        guard let faultCounts = counts.tcpFault else { throw RootNetworkSpikeFailure.worker }
        let outcome = result.outcome ?? .deadline
        let evidence = try NetworkSpikeLookupEvidence(method: c.request.method, outcome: outcome,
            fixtureReceiptCount: fixture.udpQueries, matchedPhysicalCount: counts.matchedPhysicalUDPQueries)
        // Descriptive: the fault verdict reads the timed counts, not this record's legacy validity.
        try NetworkSpikeWorkerMessage.record(.init(caseID: id, method: c.request.method, confidence: .measured, disposition: .inconclusive,
            observation: result.trigger == nil ? id.untriggered
                : NetworkSpikeInterpretation.observation(outcome: outcome, receipts: fixture.udpQueries, tunnelSYNs: try fixture.tunnelSYNs()),
            macOSBuild: c.build, elapsedMilliseconds: UInt32(min(600_000, max(0, result.elapsedMicroseconds / 1_000))), capture: counts,
            fixture: fixture, lookup: evidence, variant: variant)).frame().write(to: 3)
        if !healthy { try channel.note(NetworkSpikeFaultContext(variant: variant, result: result)) }
        // 12f: the binding facts are read at the end of the window, while its tunnel still holds its address.
        var pcbRecord = pcbSummary.map(NetworkSpikePCBRecord.init)
        if pcbRecord != nil {
            pcbRecord?.local = result.trigger.map { trigger in
                switch networkSpikeAddressOwner(trigger.client) {
                case .some(interface.name): .fixtureTunnel
                case .some: .otherInterface
                case nil: .unknown
                }
            } ?? .unknown
            pcbRecord?.bindingDecoderValid = NetworkSpikePCBSnapshot.bindingDecoderCheck()
        }
        let extras = RetryExtras(held: capture.heldPhysical ?? .init(), drained: capture.finalDrained && !capture.indexChanged,
                                 pcb: pcbRecord, selectedCaptured: selectedCaptured)
        return (result, faultCounts, NetworkSpikeTCPFaultPhase.captureQuality(capture: counts, fixture: fixture), faultConfirmed,
                observation, extras)
    }

    if healthy {
        let seeded = try seed(.tcpSeedHealthy)
        let rendered = try rendering(.tcpSeedHealthy)
        _ = try paths(.afterSeed, variant: .tcpSeedHealthy)
        let run = try faultLookup(.tcpHoldHealthy, generation: 1, guarded: false, stale: [])
        let window = NetworkSpikeHealthyHoldWindow(seeded: seeded, renderedBeforeLookup: rendered, result: run.0, captureQuality: run.2,
                                                   counts: run.1, observation: run.4, hold: hold, generation: 1)
        try channel.note(NetworkSpikeHeldFlowContext(variant: .tcpHoldHealthy, window: window, result: run.0, observation: run.4))
        return
    }

    // Between-phase reset, not a fault: retire the current tunnel, unless its
    // own detach fault already removed it. Either way the interface must be
    // confirmed gone and a fresh read must show the route purged before a new
    // tunnel exists; otherwise stop.
    func retire() throws {
        let retiring = interface
        let reset = try NetworkSpikeTCPFaultPhase.phaseRetirement(tracked: c.tunnels.contains(where: { $0.1 == retiring }),
            detach: { try c.detach(retiring) }, interfaceAbsent: { RootNetworkSpikeFeth.observe(retiring) == .absent },
            routeState: { RootNetworkSpikeRoutes.observe(route) })
        try c.emit(reset.observation, method: .routingSocket, variant: .guardReset, disposition: reset.disposition)
        guard reset.proceed else { throw RootNetworkSpikeFailure.worker }
    }

    // 12e calibration: no guard, generation 1 on the first tunnel. The
    // fixture holds the resolver's first SYN and the route is withdrawn at
    // once (no checkpoint gate); then a fresh tunnel for the stream pair.
    var generation: UInt64 = 1
    var prior: [NetworkSpikeTCPAnchor] = []
    var calibration: NetworkSpikeSYNCalibration?
    if calibrated {
        let seeded = try seed(.tcpSeedCalibration)
        let rendered = try rendering(.tcpSeedCalibration)
        _ = try paths(.afterSeed, variant: .tcpSeedCalibration)
        let run = try faultLookup(.tcpRetryCalibration, generation: generation, guarded: false, stale: [], holdOverride: .firstSYN, gateOverride: false)
        let base = NetworkSpikeTCPFaultPhase(seeded: seeded, renderedBeforeFault: rendered, result: run.0, guarded: false,
                                             captureQuality: run.2, counts: run.1, faultConfirmed: run.3)
        let phase = NetworkSpikeRetryPhase(base: base, checkpointNotObserved: false, drained: run.5.drained, held: run.5.held, pcb: run.5.pcb)
        let facts = NetworkSpikeSYNCalibration(phase: phase, result: run.0, selectedCaptured: run.5.selectedCaptured)
        try channel.note(NetworkSpikeRetryContext(variant: .tcpRetryCalibration, result: run.0, phase: phase, calibration: facts))
        try c.emit(facts.valid ? .synCalibrationValid : .synCalibrationInvalid, variant: .synCalibrationVerdict,
                   disposition: facts.valid ? .observed : .inconclusive)
        calibration = facts
        prior = run.0.trigger.map { [$0] } ?? []
        try retire()
        (interface, routeSequence, route) = try fixture(prior: prior)
        generation += 1
    }

    // Control: no guard, on the current tunnel.
    let controlSeeded = try seed(.tcpSeedControl)
    let controlRendered = try rendering(.tcpSeedControl)
    _ = try paths(.afterSeed, variant: .tcpSeedControl)
    let control = try faultLookup(retry ? .tcpRetryControl : .tcpFaultControl, generation: generation, guarded: false, stale: prior)
    let controlPhase = NetworkSpikeTCPFaultPhase(seeded: controlSeeded, renderedBeforeFault: controlRendered, result: control.0,
                                                 guarded: false, captureQuality: control.2, counts: control.1, faultConfirmed: control.3)
    // Each retry phase's evidence is noted as soon as the phase returns, so a
    // later reset or guarded-phase failure cannot discard it.
    func retryPhase(_ variant: NetworkSpikeVariant, _ base: NetworkSpikeTCPFaultPhase, _ result: NetworkSpikeFaultLookupResult,
                    _ extras: RetryExtras) throws -> NetworkSpikeRetryPhase {
        let phase = NetworkSpikeRetryPhase(base: base, checkpointNotObserved: result.checkpointNotObserved, drained: extras.drained,
                                           held: extras.held, pcb: extras.pcb)
        try channel.note(NetworkSpikeRetryContext(variant: variant, result: result, phase: phase))
        if phase.checkpointNotObserved { try c.emit(.checkpointNotObserved, variant: variant, disposition: .inconclusive) }
        return phase
    }
    let controlRetry = retry ? try retryPhase(.tcpRetryControl, controlPhase, control.0, control.5) : nil
    try retire()
    // Guarded: a fresh tunnel whose engine knows the earlier held flows.
    let stale = prior + (control.0.trigger.map { [$0] } ?? [])
    (interface, routeSequence, route) = try fixture(prior: stale)
    _ = try RootNetworkSpikeGuard.add(guardIdentity, channel: channel)
    _ = try guardSnapshot(.healthy, variant: .tcpSeedGuarded)
    let guardedSeeded = try seed(.tcpSeedGuarded)
    let guardedRendered = try rendering(.tcpSeedGuarded)
    _ = try paths(.afterSeed, variant: .tcpSeedGuarded)
    let guardedRun = try faultLookup(retry ? .tcpRetryGuarded : .tcpFaultGuarded, generation: generation + 1, guarded: true, stale: stale)
    let guardedPhase = NetworkSpikeTCPFaultPhase(seeded: guardedSeeded, renderedBeforeFault: guardedRendered, result: guardedRun.0,
                                                 guarded: true, captureQuality: guardedRun.2, counts: guardedRun.1, faultConfirmed: guardedRun.3)
    if retry, let controlRetry, let captureControlValid = calibrated ? calibration?.valid : tcpControl?.valid {
        let guardedRetry = try retryPhase(.tcpRetryGuarded, guardedPhase, guardedRun.0, guardedRun.5)
        let verdict = NetworkSpikeInterpretation.heldRetry(control: controlRetry, guarded: guardedRetry, captureControlValid: captureControlValid,
                                                           captureCovered: c.captureCovered)
        try c.emit(verdict.0, variant: .retryVerdict, disposition: verdict.1)
        return
    }
    // bindBypass stays descriptive: res_query does not use the fixture resolver.
    guard c.request.method != .bindBypass else { return }
    let verdict = NetworkSpikeInterpretation.guardTCP(control: controlPhase, guarded: guardedPhase, captureCovered: c.captureCovered)
    try c.emit(verdict.0, variant: .confinementVerdict, disposition: verdict.1)
}
#endif
