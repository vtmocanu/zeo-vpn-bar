#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import SystemConfiguration

/// Measurement 15: the first receipt-backed answer after a publication as a
/// readiness marker. One fixture tunnel with the first server's owned /32,
/// its /31 guard installed before the add, the replacement responder with
/// per-nonce receipts at measurement 15's larger bounds, and one continuous
/// capture tracking every probe name. Probing starts before the add, the
/// marker may take up to `NetworkSpikeMarker.deadline` after it, and probing
/// continues for the fixed window after it. The worker reports facts and
/// per-probe packet times on every path; the session grades only after
/// supervisor cleanup.
func rootNetworkSpikeMarker(_ c: RootNetworkSpikeCaseContext) throws {
    let channel = c.channel
    let pair = rootNetworkSpikeClock()
    let origin = pair.monotonic
    func now() -> Int64 { rootNetworkSpikeClock().monotonic - origin }
    /// A capture stamp (wall clock) mapped onto the case origin.
    func fromWall(_ stamp: Int64) -> Int64 { stamp - (pair.wall - pair.monotonic) - origin }
    let first = NetworkSpikeDNSServer.first.ipv4.map(String.init).joined(separator: ".")
    let identity = InvokingIdentity(uid: c.request.uid, gid: c.request.gid)

    // Preflight, fail closed: the first server's /31 free in any scope, its neighbour neither routed nor configured.
    let netstat = (try? RootNetworkSpikeRead.output("/usr/sbin/netstat", ["-rn", "-f", "inet"])) ?? ""
    let dns = (try? RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"])) ?? ""
    let addresses = networkSpikeInterfaceAddresses()
    let prefix = NetworkSpikeGuardPrefix.firstServerPair
    let state = (try? RootNetworkSpikeGuard.identity(prefix)).map(RootNetworkSpikeGuard.observe) ?? .unavailable
    let evidence = NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: netstat, dns: dns, addresses: addresses,
                                                                      neighbour: prefix.destination)
    let preflight = NetworkSpikeReplacementPreflight.Pair(prefix: prefix, pairRows: state == .unavailable ? nil : (state == .absent ? 0 : 1),
                                                          neighbourHostRows: evidence.hostRows, neighbourConfigured: evidence.configured)
    if NetworkSpikeReplacementPreflight.evaluate([preflight], required: [prefix]) != nil {
        try c.emit(.markerInconclusive, variant: .markerPreflight, disposition: .inconclusive)
        return
    }

    let store = try c.store()
    let fixture = try c.tunnel(server: .first, routes: [.firstServer])
    guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
    service.enableReplacement(armedLimit: NetworkSpikeMarkerLimits.armed)
    let firstRoute = try NetworkSpikeRouteIdentity(prefix: .firstServer, interface: fixture)
    let routesRead = RootNetworkSpikeRoutes.observe(firstRoute) == .matches

    guard let observer = SCDynamicStoreCreate(nil, "spike-marker-reader" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }
    let capture = try RootNetworkSpikeCapture(nonce: channel.nonce, matchDomains: [channel.nonce.label + ".a.test"],
                                              excluding: Set(c.tunnels.map { $0.1.name }), reduceTCP: true)
    capture.trackedLimit = NetworkSpikeMarkerLimits.trackedNonces
    defer { capture.close() }
    let protected = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    var baselineStable = true
    var intact = true
    var harnessFailed = false
    var nextMonitor = now()

    struct Lookup { let session: RootNetworkSpikeLookupSession; let nonce: NetworkSpikeNonce }
    var scheduler = NetworkSpikeReplacementScheduler(maximumProbes: NetworkSpikeMarkerLimits.probes)
    var running: [Int: Lookup] = [:]
    var finished: [Int: (NetworkSpikeLookupOutcome, (start: Int64, end: Int64)?)] = [:]
    var nonces: [Int: NetworkSpikeNonce] = [:]
    /// When each child was confirmed stopped: an observed upper bound on its start.
    var stoppedAt: [Int: Int64] = [:]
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
                try capture.track(nonce)
                running[index] = Lookup(session: try RootNetworkSpikeLookupSession(
                    request: .init(owner: channel.nonce, query: nonce, name: .base, method: .getaddrinfo), identity: identity), nonce: nonce)
                nonces[index] = nonce
            case .expire(let index):
                guard let lookup = running.removeValue(forKey: index) else { scheduler.reaped(index); break }
                // The slot stays occupied unless the child is confirmed stopped.
                do { try lookup.session.stop(); stoppedAt[index] = now(); scheduler.reaped(index) } catch { harnessFailed = true; lookup.session.abandon() }
            }
        }
        for (index, lookup) in running {
            guard let outcome = try lookup.session.poll(milliseconds: 0) else { continue }
            finished[index] = (outcome, lookup.session.childInterval.map { ($0.start - origin, $0.end - origin) })
            scheduler.completed(index, at: now(), succeeded: outcome == .firstAnswer || outcome == .secondAnswer)
            running.removeValue(forKey: index)
            do { try lookup.session.stop(); stoppedAt[index] = now(); scheduler.reaped(index) } catch { harnessFailed = true; lookup.session.abandon() }
        }
        Thread.sleep(forTimeInterval: 0.01)
    }
    func pump(while condition: () -> Bool) throws { while condition() { try pump() } }
    /// The outcome's server, confirmed by exactly that nonce's probe receipt.
    func answer(_ outcome: NetworkSpikeLookupOutcome, nonce: NetworkSpikeNonce, state: NetworkSpikeReplacementResponder?)
        -> NetworkSpikeDNSServer? {
        guard let state else { return nil }
        let servers = state.servers(for: nonce, kind: .probe)
        switch outcome {
        case .firstAnswer where servers == [.first]: return .first
        case .secondAnswer where servers == [.second]: return .second
        default: return nil
        }
    }
    /// A probe name's matched physical questions, UDP or TCP, fixture or other destination.
    func exposed(_ nonce: NetworkSpikeNonce?) -> Bool {
        guard let label = nonce?.label else { return false }
        let udp = capture.udpByLabel[label], tcp = capture.tcpByLabel[label]
        return (udp.map { $0.fixture + $0.other } ?? 0) > 0 || (tcp.map { $0.fixture + $0.other } ?? 0) > 0
    }
    /// Probes in slot order, from the child's own interval; a missing
    /// interval or an expired slot is never an answer.
    func probes() -> [NetworkSpikeReplacementProbe] {
        // One responder copy per call.
        let state = service.replacementState()
        return scheduler.slots.filter { !$0.reserved }.map { slot -> NetworkSpikeReplacementProbe in
            let isExposed = exposed(nonces[slot.index])
            guard !slot.expired, slot.endMicroseconds != nil,
                  let (outcome, interval) = finished[slot.index], let interval, let nonce = nonces[slot.index] else {
                // The scheduler's start: a lower bound, never a placement.
                return .init(startMicroseconds: slot.startMicroseconds, endMicroseconds: nil, succeeded: false, answeredBy: nil, exposed: isExposed,
                             startMeasured: false, latestStartMicroseconds: stoppedAt[slot.index])
            }
            let server = answer(outcome, nonce: nonce, state: state)
            return .init(startMicroseconds: interval.start, endMicroseconds: interval.end, succeeded: server != nil, answeredBy: server,
                         exposed: isExposed)
        }
    }
    /// Each probe's earliest packet times and, when later, its latest one, on the case clock.
    func packetTimes() -> [[Int64]] {
        scheduler.slots.filter { !$0.reserved }.map { slot in
            guard let label = nonces[slot.index]?.label else { return [] }
            let earliest = (capture.udpStampsByLabel[label] ?? []).map(fromWall)
            guard let last = capture.udpLastStampByLabel[label].map(fromWall), last > (earliest.max() ?? .min) else { return earliest }
            return earliest + [last]
        }
    }
    var probingEnded: Int64?
    func drain() throws {
        if probingEnded == nil { probingEnded = now() }
        scheduler.stop()
        let limit = now() + 10_000_000
        try pump(while: { !scheduler.drained && now() < limit })
        for (index, lookup) in running {
            do { try lookup.session.stop(); stoppedAt[index] = now() } catch { harnessFailed = true; lookup.session.abandon() }
        }
        running.removeAll()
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

    let guardA = try RootNetworkSpikeGuard.identity(.firstServerPair)
    let configA = try NetworkSpikeDNSConfiguration(server: .first, family: .ipv4, productShape: true)
    let domain = configA.domain(nonce: channel.nonce)
    var entryA: (UInt32, NetworkSpikeStoreIdentity)?
    var addBegan: Int64?, addReturned: Int64?, keyVerified: Int64?
    var controlsPassed = false, udpControl = false, unpublishedControl = false
    func liveFacts() -> NetworkSpikeMarkerFacts {
        .init(captureValid: true, controlsValid: true, cleanupClean: true, addReturnedMicroseconds: addReturned,
              keyVerifiedMicroseconds: keyVerified, probingEndedMicroseconds: nil,
              probes: probes())
    }
    func removeKey() throws -> Bool {
        guard let a = entryA else { return true }
        if RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: a.1, session: observer) != .absent {
            try store.remove(sequence: a.0, identity: a.1, channel: channel)
        }
        return try key(a.1, present: false, variant: .markerRemoved)
    }
    func report(cleanup: Bool) throws {
        // Capture validity as in measurement 14: drops, uninspectable packets, interface or
        // index changes, unattributable TCP and an incomplete drain invalidate it.
        let counts = try? capture.counts()
        let valid = counts.map { counts in
            counts.droppedPackets == 0 && counts.uninspectablePackets == 0 && !counts.interfaceSetChanged
                && !capture.indexChanged && capture.finalDrained && !(counts.tcp?.invalidatesCase ?? true) && baselineStable
        } ?? false
        udpControl = (counts?.controlPhysicalUDPQueries ?? 0) > 0
        unpublishedControl = capture.unpublishedControlMatches > 0
        let clean = cleanup && intact && !harnessFailed && scheduler.drained && !scheduler.exhausted
            && !(service.replacementState()?.overflowed ?? true)
        let all = probes()
        let facts = NetworkSpikeMarkerFacts(captureValid: valid, controlsValid: controlsPassed && udpControl && unpublishedControl,
            cleanupClean: clean, addReturnedMicroseconds: addReturned, keyVerifiedMicroseconds: keyVerified,
            probingEndedMicroseconds: probingEnded, probes: all)
        let tcpMatched = nonces.values.contains { nonce in (capture.tcpByLabel[nonce.label].map { $0.fixture + $0.other } ?? 0) > 0 }
        for chunk in try NetworkSpikeMarkerContext.chunked(facts, addBeganMicroseconds: addBegan, udpTimes: packetTimes(),
                                                           timesPartial: capture.udpStampsPartial, tcpMatched: tcpMatched) {
            try channel.note(chunk)
        }
    }

    do {
        // Both controls inside the continuous capture, before any publication: the
        // unmatched name (UDP physical control) and a base name in the case's own
        // domain (unpublished-name control) must each leave on the physical path.
        func control(_ name: NetworkSpikeLookupName) throws {
            let nonce = try networkSpikeNonce()
            if name == .base { try capture.trackControl(nonce) } else { try capture.track(nonce) }
            let session = try RootNetworkSpikeLookupSession(request: .init(owner: channel.nonce, query: nonce, name: name, method: .getaddrinfo),
                                                            identity: identity)
            var outcome: NetworkSpikeLookupOutcome?
            let limit = now() + 5_000_000
            while outcome == nil && now() < limit { try monitor(); outcome = try session.poll(milliseconds: 10) }
            do { try session.stop() } catch { harnessFailed = true; session.abandon() }
        }
        try control(.unmatched)
        try control(.base)
        controlsPassed = routesRead

        // The guard before the add; probing starts before the add so a probe is in flight across it.
        _ = try RootNetworkSpikeGuard.add(guardA, channel: channel)
        let warm = now() + 1_000_000
        try pump(while: { now() < warm })
        addBegan = now()
        entryA = try store.add(slot: 0, value: .dns(configA), channel: channel)
        addReturned = now()
        guard let a = entryA, let added = addReturned else { throw RootNetworkSpikeFailure.worker }
        // Within the marker deadline, probing continues while the exact key, the rendering
        // and guard A are re-read every 250 ms; the key is verified only when all three hold.
        var rendered = false
        var nextCheck = now()
        while keyVerified == nil && now() < added + NetworkSpikeMarker.deadline {
            if now() >= nextCheck {
                let keyMatches = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: a.1, session: observer) == .matches
                rendered = try NetworkSpikeResolverSnapshot(RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]))
                    .renders(domain: domain, server: first, scope: .any)
                let guardHeld = RootNetworkSpikeGuard.observe(guardA) == .matches
                // A guard seen missing or changed at any poll fails the case, even if it reappears.
                if !guardHeld { intact = false }
                if keyMatches && rendered && guardHeld { keyVerified = now(); break }
                nextCheck = now() + 250_000
            }
            try pump()
        }
        // Recorded once: the key's state now, and whether rendering was seen.
        _ = try key(a.1, present: true, variant: .markerPublished)
        try c.emit(rendered ? .expectedRendering : .unexpectedRendering, method: .resolverConfiguration, variant: .markerPublished)
        if RootNetworkSpikeGuard.observe(guardA) != .matches { intact = false }

        if keyVerified != nil {
            // The marker may take up to the deadline after the add.
            try pump(while: { liveFacts().primaryMarker == nil && now() < added + NetworkSpikeMarker.deadline })
            if let primary = liveFacts().primaryMarker, primary - added <= NetworkSpikeMarker.deadline {
                // Probing covers the fixed window after the primary marker and, within one more
                // second, after a secondary marker; the schedule itself never changes.
                let cap = primary + NetworkSpikeMarker.window + 1_000_000
                try pump(while: {
                    let end = (liveFacts().secondaryMarker ?? primary) + NetworkSpikeMarker.window + 250_000
                    return now() < min(end, cap)
                })
            }
        }
        // Outside the grading window: drain, then the key removed and proven absent.
        try drain()
        let gone = try removeKey()
        intact = intact && RootNetworkSpikeGuard.observe(guardA) == .matches
        try report(cleanup: gone)
    } catch {
        // Report what evidence exists, cleanup marked failed; the session never passes it.
        try? drain()
        try? report(cleanup: false)
        throw error
    }
}
#endif
