#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import SystemConfiguration

/// Measurement 14 direct readiness of the new server. The unscoped route to
/// 203.0.113.53 must select the owned tunnel before any socket is opened;
/// otherwise the outcome is `routeRefused` and nothing is sent. Then one UDP
/// question for a readiness nonce goes to it from the lane, with a two-second
/// reply deadline. The fixture's readiness receipt, not this reply, is the
/// evidence; a reply only shows the exchange completed.
enum RootNetworkSpikeReplacementReadiness: Equatable {
    /// A usable lookup selected another interface, or the kernel reported no
    /// route: the expected refusal once the new server's /32 is withdrawn. No
    /// socket was opened.
    case routeRefused
    /// Harness failures, never the expected refusal.
    case invalidSetup, routeLookupFailed(Int32)
    case setupFailed(Int32), sendFailed(Int32), receiveFailed(Int32)
    case timedOut
    /// A datagram arrived that does not answer the question from the server.
    case mismatched
    case replied
}

func networkSpikeReplacementReadiness(nonce: NetworkSpikeNonce, owner: NetworkSpikeNonce,
                                      tunnelIndex: UInt32) -> RootNetworkSpikeReplacementReadiness {
    var index: UInt32 = 0
    let status = zeovpn_lane_spike_server_route_get(1, 0, &index)
    switch NetworkSpikeReadinessRoute.classify(status: status, error: status == 0 ? 0 : errno, index: index, tunnelIndex: tunnelIndex) {
    case .selectsTunnel: break
    case .refused: return .routeRefused
    case .lookupFailed(let error): return .routeLookupFailed(error)
    case .invalidSetup: return .invalidSetup
    }
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { return .setupFailed(errno) }
    defer { Darwin.close(fd) }
    guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return .setupFailed(errno) }
    let server = NetworkSpikeDNSServer.second.ipv4
    let serverAddress = (UInt32(server[0]) << 24 | UInt32(server[1]) << 16 | UInt32(server[2]) << 8 | UInt32(server[3])).bigEndian
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = UInt16(53).bigEndian
    address.sin_addr.s_addr = serverAddress
    let question = NetworkSpikeReplacementResponder.question(nonce, owner: owner, id: UInt16.random(in: 1...UInt16.max))
    let payload = Array(question)
    let sent = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard sent == payload.count else { return .sendFailed(sent < 0 ? errno : EIO) }
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    var buffer = [UInt8](repeating: 0, count: 512)
    while ContinuousClock.now < deadline {
        var ready = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let result = poll(&ready, 1, 100)
        if result < 0 && errno == EINTR { continue }
        if result < 0 { return .receiveFailed(errno) }
        if result == 0 { continue }
        var from = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let count = withUnsafeMutablePointer(to: &from) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
        }
        if count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
        if count < 0 { return .receiveFailed(errno) }
        let fromServer = from.sin_family == sa_family_t(AF_INET) && from.sin_addr.s_addr == serverAddress
            && UInt16(bigEndian: from.sin_port) == 53
        return fromServer && NetworkSpikeReplacementResponder.replyMatches(Data(buffer.prefix(count)), question: question)
            ? .replied : .mismatched
    }
    return .timedOut
}
#endif

#if DEBUG
/// Measurement 14 root case. One fixture tunnel carries owned /32 routes to
/// both servers; the replacement responder answers armed nonces on both.
/// One continuous capture tracks every control, probe, held and readiness
/// nonce from the control to the final drain. Each mutation is bracketed by
/// a held probe whose reply the fixture releases only after it returned.
/// Every mutation is gated on freshly verified state. The worker sends its
/// facts on every path; the session grades only after supervisor cleanup.
func rootNetworkSpikeReplacement(_ c: RootNetworkSpikeCaseContext) throws {
    let channel = c.channel
    let readinessVariant = c.request.caseID == .replacementReadinessFails
    let pair = rootNetworkSpikeClock()
    let origin = pair.monotonic
    func now() -> Int64 { rootNetworkSpikeClock().monotonic - origin }
    /// A capture stamp (wall clock) mapped onto the case origin, for diagnostics only.
    func fromWall(_ stamp: Int64) -> Int64 { stamp - (pair.wall - pair.monotonic) - origin }
    /// Every issued lookup nonce, for diagnostics: kind, ordinal and raw outcome.
    var timeline = NetworkSpikeReplacementTimeline()
    var issued: [(kind: NetworkSpikeReplacementDiagnostic.Kind, ordinal: Int, nonce: NetworkSpikeNonce,
                  outcome: () -> NetworkSpikeLookupOutcome?)] = []
    let first = NetworkSpikeDNSServer.first.ipv4.map(String.init).joined(separator: ".")
    let second = NetworkSpikeDNSServer.second.ipv4.map(String.init).joined(separator: ".")
    let verdict: NetworkSpikeObservation = readinessVariant ? .readinessFailureInconclusive : .replacementInconclusive
    let identity = InvokingIdentity(uid: c.request.uid, gid: c.request.gid)

    // Preflight, fail closed: both /31 prefixes free in any scope, neither neighbour routed or configured.
    let netstat = (try? RootNetworkSpikeRead.output("/usr/sbin/netstat", ["-rn", "-f", "inet"])) ?? ""
    let dns = (try? RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"])) ?? ""
    let addresses = networkSpikeInterfaceAddresses()
    let pairs = [NetworkSpikeGuardPrefix.firstServerPair, .secondServerPair].map { prefix -> NetworkSpikeReplacementPreflight.Pair in
        let state = (try? RootNetworkSpikeGuard.identity(prefix)).map(RootNetworkSpikeGuard.observe) ?? .unavailable
        let evidence = NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: netstat, dns: dns, addresses: addresses,
                                                                          neighbour: prefix.destination)
        return .init(prefix: prefix, pairRows: state == .unavailable ? nil : (state == .absent ? 0 : 1),
                     neighbourHostRows: evidence.hostRows, neighbourConfigured: evidence.configured)
    }
    if NetworkSpikeReplacementPreflight.evaluate(pairs) != nil {
        try c.emit(verdict, variant: .replacementPreflight, disposition: .inconclusive)
        return
    }

    let store = try c.store()
    let fixture = try c.tunnel(server: .first, routes: [.firstServer])
    guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
    service.enableReplacement()
    let firstRoute = try NetworkSpikeRouteIdentity(prefix: .firstServer, interface: fixture)
    let secondRoute = try NetworkSpikeRouteIdentity(prefix: .secondServer, interface: fixture)
    // The second server's owned /32, added here so its sequence is known for the failure variant's withdrawal.
    let secondSequence = try RootNetworkSpikeRoutes.add(secondRoute, channel: channel)
    let routesRead = RootNetworkSpikeRoutes.observe(firstRoute) == .matches && RootNetworkSpikeRoutes.observe(secondRoute) == .matches

    guard let observer = SCDynamicStoreCreate(nil, "spike-replacement-reader" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }
    let capture = try RootNetworkSpikeCapture(nonce: channel.nonce, matchDomains: [channel.nonce.label + ".a.test"],
                                              excluding: Set(c.tunnels.map { $0.1.name }), reduceTCP: true)
    defer { capture.close() }
    let protected = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    var baselineStable = true
    var intact = true
    var harnessFailed = false
    var nextMonitor = now()

    // Probes: the scheduler paces fresh-name probes; each runs in its own lookup child.
    struct Lookup { let session: RootNetworkSpikeLookupSession; let nonce: NetworkSpikeNonce }
    var scheduler = NetworkSpikeReplacementScheduler()
    var running: [Int: Lookup] = [:]
    var finished: [Int: (NetworkSpikeLookupOutcome, (start: Int64, end: Int64)?)] = [:]
    var nonces: [Int: NetworkSpikeNonce] = [:]
    /// Reserved slots of held children; only their owner (`bracketed`) reaps them.
    var heldSlots: Set<Int> = []
    func spawn(_ nonce: NetworkSpikeNonce, name: NetworkSpikeLookupName = .base) throws -> RootNetworkSpikeLookupSession {
        try capture.track(nonce)
        return try RootNetworkSpikeLookupSession(request: .init(owner: channel.nonce, query: nonce, name: name, method: .getaddrinfo),
                                                 identity: identity)
    }
    func monitor() throws {
        try capture.sample()
        if now() >= nextMonitor {
            let current = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
            if current.primaryIdentity != protected.primaryIdentity || current.defaultRoutes != protected.defaultRoutes { baselineStable = false }
            nextMonitor = now() + 250_000
        }
    }
    func pump() throws {
        try monitor()
        for action in scheduler.tick(now: now()) {
            switch action {
            case .start(let index):
                let nonce = try networkSpikeNonce()
                service.armReplacement(nonce, kind: .probe)
                running[index] = Lookup(session: try spawn(nonce), nonce: nonce)
                nonces[index] = nonce
                issued.append((.probe, index, nonce, { finished[index]?.0 }))
            case .expire(let index):
                // A held child lives outside `running`; its owner confirms the stop.
                guard let lookup = running.removeValue(forKey: index) else {
                    if !heldSlots.contains(index) { scheduler.reaped(index) }
                    break
                }
                // The slot stays occupied unless the child is confirmed stopped.
                do { try lookup.session.stop(); scheduler.reaped(index) } catch { harnessFailed = true; lookup.session.abandon() }
            }
        }
        for (index, lookup) in running {
            guard let outcome = try lookup.session.poll(milliseconds: 0) else { continue }
            finished[index] = (outcome, lookup.session.childInterval.map { ($0.start - origin, $0.end - origin) })
            scheduler.completed(index, at: now(), succeeded: outcome == .firstAnswer || outcome == .secondAnswer)
            running.removeValue(forKey: index)
            // The slot frees only once the child is confirmed stopped.
            do { try lookup.session.stop(); scheduler.reaped(index) } catch { harnessFailed = true; lookup.session.abandon() }
        }
        Thread.sleep(forTimeInterval: 0.01)
    }
    func pump(until condition: () -> Bool, seconds: Int64) throws -> Bool {
        let limit = now() + seconds * 1_000_000
        while !condition() && now() < limit { try pump() }
        return condition()
    }
    /// The outcome's server, confirmed by exactly that nonce's receipt of `kind`.
    func answer(_ outcome: NetworkSpikeLookupOutcome, nonce: NetworkSpikeNonce, kind: NetworkSpikeReplacementResponder.Kind)
        -> NetworkSpikeDNSServer? {
        guard let state = service.replacementState() else { return nil }
        let servers = state.servers(for: nonce, kind: kind)
        switch outcome {
        case .firstAnswer where servers == [.first]: return .first
        case .secondAnswer where servers == [.second]: return .second
        default: return nil
        }
    }
    // Probes for grading use the child's own interval; a missing interval is never an answer.
    var extra: [NetworkSpikeReplacementProbe] = []
    func probes() -> [NetworkSpikeReplacementProbe] {
        scheduler.slots.filter { !$0.reserved }.map { slot -> NetworkSpikeReplacementProbe in
            // Only an on-time completion counts: an expired slot is never an answer.
            guard !slot.expired, slot.endMicroseconds != nil,
                  let (outcome, interval) = finished[slot.index], let interval, let nonce = nonces[slot.index] else {
                return .init(startMicroseconds: slot.startMicroseconds, endMicroseconds: nil, succeeded: false, answeredBy: nil, exposed: false,
                             startMeasured: false)
            }
            let server = answer(outcome, nonce: nonce, kind: .probe)
            return .init(startMicroseconds: interval.start, endMicroseconds: interval.end, succeeded: server != nil, answeredBy: server,
                         exposed: false)
        } + extra
    }
    func answeredBy(_ server: NetworkSpikeDNSServer, after: Int64 = .min) -> Bool {
        probes().contains { $0.answer == server && $0.startMicroseconds > after }
    }
    /// A held bracket around `mutate`: the held child's question must reach the
    /// fixture before the mutation begins; its reply is released only after the
    /// mutation returned. Nil bracket when the receipt, hold or release fails.
    /// Nil (mutation skipped) when no slot frees within 10 s or the held
    /// question is not received within 2 s; the transition then has no coverage.
    func bracketed(_ mutate: () throws -> Void) throws -> (NetworkSpikeReplacementMutation, NetworkSpikeReplacementHeldBracket?)? {
        var slot: Int?
        let slotLimit = now() + 10_000_000
        while slot == nil && now() < slotLimit {
            slot = scheduler.reserve(now: now())
            if slot == nil { try pump() }
        }
        guard let slot else { return nil }
        heldSlots.insert(slot)
        let nonce = try networkSpikeNonce()
        service.armReplacement(nonce, kind: .held)
        var heldOutcome: NetworkSpikeLookupOutcome?
        let heldOrdinal = issued.filter { $0.kind == .held }.count
        issued.append((.held, heldOrdinal, nonce, { heldOutcome }))
        // The receipt window opens before the child is handed its work.
        let spawned = now()
        let held = try spawn(nonce)
        var releasedReply = false
        defer {
            // The hold always ends: released here at the latest, then the child is stopped before the slot frees.
            if !releasedReply { _ = service.releaseReplacement(nonce) }
        }
        var received: Int64?
        let receiptLimit = now() + 2_000_000
        while received == nil && now() < receiptLimit {
            try pump()
            received = service.replacementState()?.firstReceipt(for: nonce).map { $0 - origin }
        }
        // A receipt outside the wait window does not count.
        if let at = received, at < spawned || at > receiptLimit { received = nil }
        func finish() -> (NetworkSpikeLookupOutcome?, (Int64, Int64)?) {
            var outcome: NetworkSpikeLookupOutcome?
            let replyLimit = now() + 5_000_000
            while outcome == nil && now() < replyLimit {
                try? monitor()
                outcome = try? held.poll(milliseconds: 10)
            }
            let interval = held.childInterval.map { ($0.start - origin, $0.end - origin) }
            heldOutcome = outcome
            scheduler.completed(slot, at: now(), succeeded: outcome != nil)
            do { try held.stop(); scheduler.reaped(slot); heldSlots.remove(slot) } catch { harnessFailed = true; held.abandon() }
            // The slot's deadline decision stands: an expired held lookup is no bracket.
            let onTime = scheduler.slots.first { $0.index == slot }.map { !$0.expired && $0.endMicroseconds != nil } ?? false
            return (onTime ? outcome : nil, onTime ? interval : nil)
        }
        guard let received else {
            releasedReply = service.releaseReplacement(nonce)
            _ = finish()
            return nil
        }
        let ready = now()
        while now() <= ready { Thread.sleep(forTimeInterval: 0.0005) }
        let began = now()
        try mutate()
        let returned = now()
        // The hold limit is decided before the reply is released: a mutation
        // returning more than 4 s after the receipt cannot qualify.
        let qualifies = returned - received < NetworkSpikeReplacementResponder.holdLimit
        // False when the responder already ended the hold at its limit: never a bracket.
        releasedReply = service.releaseReplacement(nonce)
        let (outcome, interval) = finish()
        let mutation = NetworkSpikeReplacementMutation(beganMicroseconds: began, returnedMicroseconds: returned)
        guard qualifies, releasedReply, let outcome, let interval else { return (mutation, nil) }
        let server = answer(outcome, nonce: nonce, kind: .held)
        extra.append(.init(startMicroseconds: interval.0, endMicroseconds: interval.1, succeeded: server != nil, answeredBy: server,
                           exposed: false))
        return (mutation, .init(childStartMicroseconds: interval.0, receiptMicroseconds: received, childEndMicroseconds: interval.1))
    }
    func drain() throws {
        scheduler.stop()
        _ = try pump(until: { scheduler.drained }, seconds: 10)
        for (_, lookup) in running { do { try lookup.session.stop() } catch { harnessFailed = true; lookup.session.abandon() } }
        running.removeAll()
        timeline.drainEnded = now()
    }
    func guards(_ required: [NetworkSpikeGuardIdentity]) -> Bool {
        let ok = required.allSatisfy { RootNetworkSpikeGuard.observe($0) == .matches }
        if !ok { intact = false }
        return ok
    }
    func key(_ entry: NetworkSpikeStoreIdentity, present: Bool, variant: NetworkSpikeVariant) throws -> Bool {
        let state = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: entry, session: observer)
        if state == .matches || state == .absent {
            try c.emit(state == .matches ? .keyPersisted : .keyRemoved, method: .dynamicStore, variant: variant)
        }
        let expected = state == (present ? .matches : .absent)
        if !expected { intact = false }
        return expected
    }
    func snapshot() throws -> NetworkSpikeResolverSnapshot {
        NetworkSpikeResolverSnapshot(try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]))
    }
    /// Capture validity for measurement 14: drops, uninspectable packets,
    /// interface or index changes, unattributable TCP and an incomplete drain
    /// invalidate it; bare SYNs stay descriptive.
    var sealedCounts: NetworkSpikeCaptureCounts?
    var sealedValid = false
    func sealed() throws -> (valid: Bool, exposure: Bool, controls: Bool) {
        let counts = try capture.counts()
        sealedCounts = counts
        let tcp = counts.tcp
        let valid = counts.droppedPackets == 0 && counts.uninspectablePackets == 0 && !counts.interfaceSetChanged
            && !capture.indexChanged && capture.finalDrained && !(tcp?.invalidatesCase ?? true) && baselineStable
        sealedValid = valid
        let exposure = counts.matchedPhysicalUDPQueries > 0 || (tcp?.matchedPhysicalTCPQueries ?? 0) > 0
        // The UDP physical control: the unmatched name's UDP question on the physical path.
        udpControl = counts.controlPhysicalUDPQueries > 0
        // The unpublished-name control: a base name asked before any publication, on the physical path.
        unpublishedControl = capture.unpublishedControlMatches > 0
        return (valid, exposure, udpControl && unpublishedControl)
    }

    let guardA = try RootNetworkSpikeGuard.identity(.firstServerPair)
    let guardB = try RootNetworkSpikeGuard.identity(.secondServerPair)
    let configA = try NetworkSpikeDNSConfiguration(server: .first, family: .ipv4, productShape: true)
    let configB = try NetworkSpikeDNSConfiguration(server: .second, family: .ipv4, productShape: true)
    let domain = configA.domain(nonce: channel.nonce)
    var entryA: (UInt32, NetworkSpikeStoreIdentity)?
    var entryB: (UInt32, NetworkSpikeStoreIdentity)?
    var aAbsent: Int64?
    var bAbsent = false
    // Facts so far, so every exit path can still report its evidence.
    var aReady = false, bPathReady = false, bothRendered = false, controlsPassed = false
    var addB: (NetworkSpikeReplacementMutation, NetworkSpikeReplacementHeldBracket?)?
    var removeA: (NetworkSpikeReplacementMutation, NetworkSpikeReplacementHeldBracket?)?
    var udpControl = false, unpublishedControl = false
    var withdrawalVerified = false, readinessFailed = false, aStill = false
    var freshFrom = 0
    func removeKeys() throws -> Bool {
        timeline.keyCleanupBegan = now()
        defer { timeline.keyCleanupEnded = now() }
        var gone = true
        for entry in [entryA, entryB].compactMap({ $0 }) where RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: entry.1, session: observer) != .absent {
            try store.remove(sequence: entry.0, identity: entry.1, channel: channel)
            gone = try key(entry.1, present: false, variant: .replacementBRemoved) && gone
        }
        return gone
    }
    func diagnostics() throws {
        let receipts = service.replacementState()?.receipts ?? []
        let rows = issued.map { entry -> NetworkSpikeReplacementDiagnostic in
            let mine = receipts.filter { $0.nonce == entry.nonce }
            let udp = capture.udpByLabel[entry.nonce.label]
            let tcp = capture.tcpByLabel[entry.nonce.label]
            let exposure = (udp == nil && tcp == nil) ? nil : NetworkSpikeReplacementDiagnostic.Exposure(
                udpFixture: udp?.fixture ?? 0, udpOther: udp?.other ?? 0, tcpFixture: tcp?.fixture ?? 0, tcpOther: tcp?.other ?? 0,
                firstUDPMicroseconds: udp.map { fromWall($0.firstStamp) })
            return .init(kind: entry.kind, ordinal: entry.ordinal, outcome: entry.outcome(),
                         firstReceiptAtFirst: mine.first { $0.server == .first }.map { $0.atMicroseconds - origin },
                         firstReceiptAtSecond: mine.first { $0.server == .second }.map { $0.atMicroseconds - origin }, exposure: exposure)
        }
        // Unavailable, never zero: without a sealed capture there is no aggregate, and the rows are partial.
        let aggregate = sealedCounts.map { c in
            NetworkSpikeReplacementAggregate(matchedUDP: c.matchedPhysicalUDPQueries,
                elsewhereUDP: c.matchedElsewherePhysicalUDPQueries ?? 0, controlUDP: c.controlPhysicalUDPQueries,
                unpublishedControlUDP: capture.unpublishedControlMatches, matchedTCP: c.tcp?.matchedPhysicalTCPQueries ?? 0,
                elsewhereTCP: c.tcp?.matchedElsewherePhysicalTCPQueries ?? 0, controlTCP: c.tcp?.controlPhysicalTCPQueries ?? 0,
                unattributedTCPFlows: c.tcp?.unattributedTCPFlows ?? 0, physicalTCPSYNs: c.physicalTCPSYNs,
                droppedPackets: c.droppedPackets, uninspectablePackets: c.uninspectablePackets)
        }
        // Counters are kept even when the capture is not valid (a capped drain, drops, a reducer limit),
        // but the rows are then partial, as they are when the responder overflowed.
        let complete = aggregate != nil && sealedValid && !(service.replacementState()?.overflowed ?? true)
        let header = NetworkSpikeReplacementDiagnosticsHeader(timeline: timeline, aggregate: aggregate, observationsComplete: complete)
        for chunk in try NetworkSpikeReplacementDiagnostics.chunked(rows, header: header) { try channel.note(chunk) }
    }
    func report(cleanup: Bool) throws {
        defer { try? diagnostics() }
        let seal: (valid: Bool, exposure: Bool, controls: Bool) = (try? sealed()) ?? (false, false, false)
        let clean = cleanup && !harnessFailed && scheduler.drained && !scheduler.exhausted
            && !(service.replacementState()?.overflowed ?? true)
        if readinessVariant {
            try channel.note(NetworkSpikeReadinessFailureFacts(captureValid: seal.valid, controlsValid: controlsPassed && udpControl && unpublishedControl,
                withdrawalVerified: withdrawalVerified, readinessFailed: readinessFailed, bNeverAdded: entryB == nil,
                aAndGuardsIntact: aStill && intact, cleanupClean: clean, otherExposure: seal.exposure,
                probes: Array(probes().dropFirst(freshFrom))))
        } else {
            try channel.note(NetworkSpikeReplacementFacts(captureValid: seal.valid, controlsValid: controlsPassed && udpControl && unpublishedControl,
                aReady: aReady, bPathReady: bPathReady, addB: addB?.0, addBHeld: addB?.1, bothRendered: bothRendered,
                removeA: removeA?.0, removeAHeld: removeA?.1, aAbsentVerifiedMicroseconds: aAbsent,
                guardsAndKeysIntact: intact && routesRead, otherExposure: seal.exposure, cleanupClean: clean, probes: probes()))
        }
    }

    do {
        // Both controls inside the continuous capture, before any publication: the
        // unmatched name (UDP physical control) and a base name in the case's own
        // domain (unpublished-name control) must each leave on the physical path.
        func control(_ name: NetworkSpikeLookupName) throws {
            let nonce = try networkSpikeNonce()
            var controlOutcome: NetworkSpikeLookupOutcome?
            issued.append((name == .base ? .unpublishedControl : .unmatchedControl, 0, nonce, { controlOutcome }))
            let session: RootNetworkSpikeLookupSession
            if name == .base {
                try capture.trackControl(nonce)
                session = try RootNetworkSpikeLookupSession(request: .init(owner: channel.nonce, query: nonce, name: .base, method: .getaddrinfo),
                                                            identity: identity)
            } else {
                session = try spawn(nonce, name: name)
            }
            var outcome: NetworkSpikeLookupOutcome?
            let limit = now() + 5_000_000
            while outcome == nil && now() < limit { try monitor(); outcome = try session.poll(milliseconds: 10) }
            controlOutcome = outcome
            do { try session.stop() } catch { harnessFailed = true; session.abandon() }
        }
        try control(.unmatched)
        try control(.base)
        timeline.controlsEnded = now()
        controlsPassed = routesRead

        // aPublished: guard A, key A, its readiness.
        _ = try RootNetworkSpikeGuard.add(guardA, channel: channel)
        entryA = try store.add(slot: 0, value: .dns(configA), channel: channel)
        timeline.aPublished = now()
        guard let a = entryA else { throw RootNetworkSpikeFailure.worker }
        let aRead = try key(a.1, present: true, variant: .replacementAPublished)
        let aRendered = try snapshot().renders(domain: domain, server: first, scope: .any)
        try c.emit(aRendered ? .expectedRendering : .unexpectedRendering, method: .resolverConfiguration, variant: .replacementAPublished)
        let aAnswered = try pump(until: { answeredBy(.first) }, seconds: 10)
        aReady = aRead && aRendered && aAnswered && guards([guardA])

        // bReady: guard B, then the direct readiness query (after the withdrawal in the variant).
        _ = try RootNetworkSpikeGuard.add(guardB, channel: channel)
        if readinessVariant {
            try channel.remove(sequence: secondSequence, resource: .route(secondRoute)) {
                guard RootNetworkSpikeRoutes.remove(secondRoute), RootNetworkSpikeRoutes.observe(secondRoute) == .absent else {
                    throw RootNetworkSpikeFailure.worker
                }
            }
            withdrawalVerified = RootNetworkSpikeRoutes.observe(secondRoute) == .absent
            timeline.bWithdrawn = now()
        }
        let readinessNonce = try networkSpikeNonce()
        service.armReplacement(readinessNonce, kind: .readiness)
        try capture.track(readinessNonce)
        issued.append((.readiness, 0, readinessNonce, { nil }))
        let readiness = networkSpikeReplacementReadiness(nonce: readinessNonce, owner: channel.nonce, tunnelIndex: fixture.index)
        let readinessReceipt = service.replacementState()?.servers(for: readinessNonce, kind: .readiness) == [.second]
        timeline.readinessEnded = now()
        try c.emit(readiness == .replied && readinessReceipt ? .secondResolver : .noAnswer, method: .udpEcho, variant: .replacementBReady)
        bPathReady = readiness == .replied && readinessReceipt && guards([guardA, guardB]) && !readinessVariant

        if readinessVariant {
            readinessFailed = readiness == .routeRefused && !readinessReceipt
            freshFrom = probes().count
            _ = try pump(until: { probes().dropFirst(freshFrom).filter { $0.answer != nil }.count >= 3 }, seconds: 10)
            aStill = try key(a.1, present: true, variant: .replacementBReady) && guards([guardA, guardB])
            try drain()
            let gone = try removeKeys()
            try report(cleanup: gone)
            return
        }

        // overlap: only from verified A readiness and B's tunnel path.
        if aReady && bPathReady {
            addB = try bracketed { entryB = try store.add(slot: 1, value: .dns(configB), channel: channel) }
            timeline.addBBegan = addB?.0.beganMicroseconds; timeline.addBReturned = addB?.0.returnedMicroseconds
            // A skipped add (no slot or no held receipt) leaves B unpublished; the case goes to cleanup.
            if let b = entryB {
            let dwellEnd = now() + 10_000_000
            var nextRender = now()
            while now() < dwellEnd {
                try pump()
                if !bothRendered, now() >= nextRender {
                    nextRender = now() + 1_000_000
                    let view = try snapshot()
                    bothRendered = view.renders(domain: domain, server: first, scope: .any) && view.renders(domain: domain, server: second, scope: .any)
                }
            }
            try c.emit(bothRendered ? .expectedRendering : .unexpectedRendering, method: .resolverConfiguration, variant: .replacementOverlap)
            // Fresh exact reads gate A's removal, with both renderings and B's verified tunnel path
            // (the measurement gate after the first run: B's service is required after A's absence).
            let fresh = try key(a.1, present: true, variant: .replacementOverlap) && key(b.1, present: true, variant: .replacementOverlap)
                && guards([guardA, guardB])
            let view = try snapshot()
            let renderedNow = view.renders(domain: domain, server: first, scope: .any) && view.renders(domain: domain, server: second, scope: .any)
            if fresh && renderedNow && bothRendered && bPathReady {
                removeA = try bracketed { try store.remove(sequence: a.0, identity: a.1, channel: channel) }
                timeline.removeABegan = removeA?.0.beganMicroseconds; timeline.removeAReturned = removeA?.0.returnedMicroseconds
                let deadline = removeA == nil ? now() : now() + 5_000_000
                while now() < deadline {
                    try pump()
                    if RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: a.1, session: observer) == .absent {
                        aAbsent = now(); timeline.aAbsentVerified = aAbsent; break
                    }
                }
                _ = try key(a.1, present: false, variant: .replacementARemoved)
                _ = try key(b.1, present: true, variant: .replacementARemoved)
                if let absent = aAbsent { _ = try pump(until: { answeredBy(.second, after: absent) }, seconds: 5) }
                _ = guards([guardA, guardB])
            }
            }
        }
        // Outside the grading window: drain, then every remaining key removed and proven absent.
        try drain()
        bAbsent = try removeKeys()
        try report(cleanup: bAbsent)
    } catch {
        // Report what evidence exists, cleanup marked failed; the session never passes it.
        try? drain()
        try? report(cleanup: false)
        throw error
    }
}

/// The host's IPv4 interface addresses, as dotted text; nil when unreadable.
func networkSpikeInterfaceAddresses() -> [String]? {
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0, let first = head else { return nil }
    defer { freeifaddrs(head) }
    var result: [String] = []
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let entry = cursor {
        if let address = entry.pointee.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET) {
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                var value = pointer.pointee.sin_addr
                _ = inet_ntop(AF_INET, &value, &text, socklen_t(text.count))
            }
            result.append(String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
        }
        cursor = entry.pointee.ifa_next
    }
    return result
}
#endif
