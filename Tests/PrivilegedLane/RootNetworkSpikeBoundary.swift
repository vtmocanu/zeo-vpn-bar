#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import SystemConfiguration
import VPNCore
@testable import ZeoVPNHelperCore

/// One evaluation of the DNS configured checkpoint, gathered on the poll
/// thread, with measurement 15's own verification from the same reads.
private struct RootNetworkSpikeBoundaryEvaluation {
    let poll: NetworkSpikeBoundaryPoll
    /// Measurement 15's verification held: the exact key, the lenient
    /// rendering match and guard A.
    let markerVerified: Bool
}

/// Runs `work` on its own thread once the slot is claimed; false when it is busy or its result is untaken.
private func rootNetworkSpikeBackground<T: Sendable>(_ slot: NetworkSpikePollSlot<T>, _ work: @escaping @Sendable () -> T) -> Bool {
    guard slot.begin() else { return false }
    Thread { slot.complete(work()) }.start()
    return true
}

/// Measurements 16 and 17: the DNS configured checkpoint as the readiness
/// boundary, under the consecutive (16) or separated two-pass (17) rule.
/// Measurement 15's fixture: one tunnel with the first server's owned /32,
/// its /31 guard installed before the add, the replacement responder with
/// per-nonce receipts and one continuous capture. Probing starts before the
/// add, with one probe reserved just before it so its interval may bracket
/// the add. The checkpoint is evaluated one poll at a time, at least 50 ms
/// apart until the rule's boundary is sought (the first pass for 16;
/// readiness, within the deadline, for 17) and 250 ms apart after, through
/// the later boundary's window and end check. Measurement 17 also reserves a
/// fresh probe while a run's anchor is open and in the 250 ms after readiness,
/// retried while each interval is open, within the two-lookup limit. The worker reports facts, the poll trace
/// and per-probe packet times on every path; the session grades only after
/// supervisor cleanup.
func rootNetworkSpikeBoundary(_ c: RootNetworkSpikeCaseContext, rule: NetworkSpikeBoundaryRule) throws {
    let channel = c.channel
    let pair = rootNetworkSpikeClock()
    let origin = pair.monotonic
    @Sendable func now() -> Int64 { rootNetworkSpikeClock().monotonic - origin }
    func fromWall(_ stamp: Int64) -> Int64 { stamp - (pair.wall - pair.monotonic) - origin }
    let first = NetworkSpikeDNSServer.first.ipv4.map(String.init).joined(separator: ".")
    let identity = InvokingIdentity(uid: c.request.uid, gid: c.request.gid)

    // Preflight, fail closed, as measurement 15.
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
        try c.emit(.configuredInconclusive, variant: .boundaryPreflight, disposition: .inconclusive)
        return
    }

    let store = try c.store()
    let fixture = try c.tunnel(server: .first, routes: [.firstServer])
    guard let service = c.services.last else { throw RootNetworkSpikeFailure.worker }
    service.enableReplacement(armedLimit: NetworkSpikeMarkerLimits.armed)
    let firstRoute = try NetworkSpikeRouteIdentity(prefix: .firstServer, interface: fixture)
    let routesRead = RootNetworkSpikeRoutes.observe(firstRoute) == .matches

    guard let observer = SCDynamicStoreCreate(nil, "spike-boundary-reader" as CFString, nil, nil),
          let pollObserver = SCDynamicStoreCreate(nil, "spike-boundary-poll" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }
    let capture = try RootNetworkSpikeCapture(nonce: channel.nonce, matchDomains: [channel.nonce.label + ".a.test"],
                                              excluding: Set(c.tunnels.map { $0.1.name }), reduceTCP: true)
    capture.trackedLimit = NetworkSpikeMarkerLimits.trackedNonces
    defer { capture.close() }
    let protected = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    var baselineStable = true
    var intact = true
    var harnessFailed = false
    var nextMonitor = now()
    // The stability check reads routes and the store through subprocesses, so it runs off the case loop.
    let stability = NetworkSpikePollSlot<Bool>()
    var stabilityStopped = false
    let protectedIdentity = protected.primaryIdentity, protectedRoutes = protected.defaultRoutes, stabilityNonce = channel.nonce

    // The checkpoint's expected entry and the publication stamp, all from this case.
    let configA = try NetworkSpikeDNSConfiguration(server: .first, family: .ipv4, productShape: true)
    let domain = configA.domain(nonce: channel.nonce)
    let guardA = try RootNetworkSpikeGuard.identity(.firstServerPair)
    guard let serverAddress = IPAddressLiteral(rawValue: first), let matchDomain = DNSDomain(rawValue: domain),
          let guardPrefix = IPPrefix(rawValue: prefix.destination + "/31"),
          let guardRoute = GuardRoute(prefix: guardPrefix, loopbackIndex: guardA.loopbackIndex),
          let attempt = AttemptID(rawValue: rule == .separated ? "0000feed-0000-4000-8000-000000000017" : "0000feed-0000-4000-8000-000000000016"),
          let resolverKey = ResolverKey(token: String(repeating: String(channel.nonce.label.dropFirst()), count: 2))
    else { throw RootNetworkSpikeFailure.worker }
    let expected = try ResolverEntry(servers: [serverAddress], matchDomains: [matchDomain], interfaceName: nil)
    let publication = DNSConfiguredCheckpoint.Publication(attempt: attempt, key: resolverKey)

    struct Lookup { let session: RootNetworkSpikeLookupSession; let nonce: NetworkSpikeNonce }
    var scheduler = NetworkSpikeReplacementScheduler(maximumProbes: NetworkSpikeMarkerLimits.probes)
    var running: [Int: Lookup] = [:]
    var finished: [Int: (NetworkSpikeLookupOutcome, (start: Int64, end: Int64)?)] = [:]
    var nonces: [Int: NetworkSpikeNonce] = [:]
    var stoppedAt: [Int: Int64] = [:]

    var entryA: (UInt32, NetworkSpikeStoreIdentity)?
    var addBegan: Int64?, addReturned: Int64?, keyVerified: Int64?
    var polls: [NetworkSpikeBoundaryPoll] = []
    let poller = NetworkSpikePollSlot<RootNetworkSpikeBoundaryEvaluation>()
    var polling = false
    var nextPoll: Int64 = 0
    /// No poll may block past this: the primary deadline, then the follow-up cap.
    var phaseDeadline: Int64 = 0
    var pollsRefused = false
    /// Measurement 17: readiness once confirmed, the current run's anchor, and
    /// the anchor and readiness a fresh probe was reserved for.
    var ready: Int64?
    var anchor: Int64?
    var probedAnchor: Int64?
    var probedReady = false

    /// One checkpoint evaluation; runs on the poll thread with its own store session.
    func evaluation(identity: NetworkSpikeStoreIdentity, deadline: Int64) -> @Sendable () -> RootNetworkSpikeBoundaryEvaluation {
        let nonce = channel.nonce, tunnelIndex = fixture.index, serverID = NetworkSpikeRoutePrefix.firstServer.nativeID
        nonisolated(unsafe) let session = pollObserver
        return {
            let start = now()
            func done(_ outcome: NetworkSpikeBoundaryPoll.Outcome, verified: Bool = false) -> RootNetworkSpikeBoundaryEvaluation {
                // A poll that ends past its deadline is failed, whatever it read, so it can never satisfy a window.
                let end = max(start, now())
                let late = end > deadline
                // A poll's own times are monotonic and bounded; a construction failure cannot happen for them.
                return .init(poll: try! .init(startMicroseconds: start, endMicroseconds: end, outcome: late ? .failed : outcome),
                             markerVerified: verified && !late)
            }
            let keyState = RootNetworkSpikeStore.observe(nonce: nonce, identity: identity, session: session)
            let readback: ResolverStoreValue = keyState == .matches ? .entry(expected) : keyState == .absent ? .absent : .unreadable
            // The budget left after the key read bounds the scutil read; a read that still finishes late is recorded failed.
            let remaining = deadline - now()
            guard remaining > 0, let bytes = try? RootNetworkSpikeRead.bytes("/usr/sbin/scutil", ["--dns"], timeout: .microseconds(remaining))
            else { return done(.failed) }
            var rendering: [DNSConfiguredCheckpoint.RenderedResolver]?
            if case .success(let dump) = NetworkSpikeResolverDump.parse(bytes) {
                var blocks: [DNSConfiguredCheckpoint.RenderedResolver]? = []
                for resolver in dump.resolvers where resolver.section == .ordinary {
                    let servers = resolver.nameservers.map { server -> DNSConfiguredCheckpoint.RenderedResolver.PrintedServer in
                        switch server {
                        case .ipv4(let text), .ipv6(let text): .address(text)
                        case .zonedIPv6: .zoned
                        }
                    }
                    do {
                        if let block = try DNSConfiguredCheckpoint.RenderedResolver.printed(domain: resolver.domain, servers: servers,
                                                                                             port: resolver.port, interfaceIndex: resolver.interface?.index) {
                            blocks?.append(block)
                        }
                    } catch { blocks = nil; break }
                }
                rendering = blocks
            }
            // The route reads block too: none starts once the budget is spent.
            guard now() < deadline else { return done(.failed) }
            var index: UInt32 = 0
            let status = zeovpn_lane_spike_server_route_get(serverID, 0, &index)
            let route: DNSConfiguredCheckpoint.ServerRoute? = status == 0 ? (index == tunnelIndex ? .tunnel(interfaceIndex: tunnelIndex) : .other)
                : errno == ESRCH ? .other : nil
            guard now() < deadline else { return done(.failed) }
            let rows = try? POSIXRouteTable().routes(of: .ipv4)
            let guardState = GuardRouteMatcher.observe(guardRoute, in: rows)
            let result = DNSConfiguredCheckpoint.evaluate(.init(
                publication: publication, expected: expected, tunnelInterfaceIndex: tunnelIndex, requiredGuards: [guardRoute],
                readback: (publication, readback), rendering: rendering.map { (publication, $0) },
                serverRoutes: route.map { (publication, [serverAddress: $0]) }, guards: guardState.map { (publication, [guardRoute: $0]) }))
            // Measurement 15's own verification from the same reads: its lenient parser, the exact key and the guard.
            let verified = keyState == .matches && guardState == .matching
                && NetworkSpikeResolverSnapshot(String(decoding: bytes, as: UTF8.self)).renders(domain: domain, server: first, scope: .any)
            switch result {
            case .configured: return done(.configured, verified: verified)
            case .notConfigured(let reasons):
                var mirrored = NetworkSpikeBoundaryReasons()
                for reason in reasons {
                    switch reason {
                    case .keyMissing: mirrored.insert(.keyMissing)
                    case .keyChanged: mirrored.insert(.keyChanged)
                    case .notRendered: mirrored.insert(.notRendered)
                    case .serverRouteElsewhere: mirrored.insert(.serverRouteElsewhere)
                    case .guardMissing: mirrored.insert(.guardMissing)
                    case .guardChanged: mirrored.insert(.guardChanged)
                    case .unreadable: mirrored.insert(.unreadable)
                    }
                }
                return done(.notConfigured(mirrored), verified: verified)
            }
        }
    }

    func monitor() throws {
        try capture.sample()
        if let stable = stability.take(), !stable { baselineStable = false }
        if !stabilityStopped, now() >= nextMonitor, rootNetworkSpikeBackground(stability, {
            guard let current = try? RootNetworkSpikeBaseline.capture(nonce: stabilityNonce) else { return false }
            return current.primaryIdentity == protectedIdentity && current.defaultRoutes == protectedRoutes
        }) {
            nextMonitor = now() + 250_000
        }
    }
    func primary() -> Int64? { polls.first(where: \.configured)?.endMicroseconds }
    /// The poll trace so far, for the rules' boundaries.
    func traced() -> NetworkSpikeBoundaryFacts? {
        try? .init(captureValid: true, controlsValid: true, cleanupClean: true, addBeganMicroseconds: addBegan, addReturnedMicroseconds: addReturned,
                   probingEndedMicroseconds: nil, polls: polls, probes: [])
    }
    /// A fresh probe outside the cadence, when a lookup slot is free; false when none was.
    func reserveProbe() throws -> Bool {
        guard let index = scheduler.reserve(now: now()) else { return false }
        try startLookup(index)
        return true
    }
    /// Collects a finished poll and starts the next one when due; one poll in flight.
    func servicePolls() throws {
        if let result = poller.take() {
            if polls.count < NetworkSpikeBoundaryLimits.polls { polls.append(result.poll) } else { pollsRefused = true }
            if result.markerVerified, keyVerified == nil { keyVerified = result.poll.endMicroseconds }
            if rule == .separated, ready == nil, let state = traced()?.readiness { ready = state.boundary; anchor = state.anchor }
        }
        // Measurement 17: one fresh probe in each open interval, between a run's anchor and readiness and just after
        // readiness, retried on every pump while the interval is open and both lookup slots are busy.
        if rule == .separated {
            if let ready {
                if !probedReady, now() <= ready + NetworkSpikeBoundary.followUpSpacing { probedReady = try reserveProbe() }
            } else if let anchor, anchor != probedAnchor, try reserveProbe() {
                probedAnchor = anchor
            }
        }
        // The slot stays claimed until its result is taken above, so a pending completion is never overwritten.
        guard polling, let a = entryA, let added = addReturned, now() >= nextPoll, now() < phaseDeadline,
              polls.count < NetworkSpikeBoundaryLimits.polls else { return }
        let start = now()
        guard rootNetworkSpikeBackground(poller, evaluation(identity: a.1, deadline: min(start + 5_000_000, phaseDeadline))) else { return }
        // Readiness is sought only within the deadline, so a late or missing one cannot exhaust the poll bound.
        let seeking = switch rule {
        case .consecutive: primary() == nil
        case .separated: ready == nil && start < added + NetworkSpikeBoundary.deadline
        }
        nextPoll = start + (seeking ? NetworkSpikeBoundary.pollSpacing : NetworkSpikeBoundary.followUpSpacing)
    }
    func startLookup(_ index: Int) throws {
        let nonce = try networkSpikeNonce()
        service.armReplacement(nonce, kind: .probe)
        try capture.track(nonce)
        running[index] = Lookup(session: try RootNetworkSpikeLookupSession(
            request: .init(owner: channel.nonce, query: nonce, name: .base, method: c.request.method), identity: identity), nonce: nonce)
        nonces[index] = nonce
    }
    func pump() throws {
        try monitor()
        try servicePolls()
        for action in scheduler.tick(now: now()) {
            switch action {
            case .start(let index): try startLookup(index)
            case .expire(let index):
                guard let lookup = running.removeValue(forKey: index) else { scheduler.reaped(index); break }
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
        Thread.sleep(forTimeInterval: 0.005)
    }
    func pump(while condition: () -> Bool) throws { while condition() { try pump() } }
    func answer(_ outcome: NetworkSpikeLookupOutcome, nonce: NetworkSpikeNonce, state: NetworkSpikeReplacementResponder?) -> NetworkSpikeDNSServer? {
        guard let state else { return nil }
        let servers = state.servers(for: nonce, kind: .probe)
        switch outcome {
        case .firstAnswer where servers == [.first]: return .first
        case .secondAnswer where servers == [.second]: return .second
        default: return nil
        }
    }
    func exposed(_ nonce: NetworkSpikeNonce?) -> Bool {
        guard let label = nonce?.label else { return false }
        let udp = capture.udpByLabel[label], tcp = capture.tcpByLabel[label]
        return (udp.map { $0.fixture + $0.other } ?? 0) > 0 || (tcp.map { $0.fixture + $0.other } ?? 0) > 0
    }
    /// Every lookup in slot order, the reserved transition probe included.
    func probes() -> [NetworkSpikeReplacementProbe] {
        let state = service.replacementState()
        return scheduler.slots.map { slot -> NetworkSpikeReplacementProbe in
            let isExposed = exposed(nonces[slot.index])
            guard !slot.expired, slot.endMicroseconds != nil,
                  let (outcome, interval) = finished[slot.index], let nonce = nonces[slot.index] else {
                return .init(startMicroseconds: slot.startMicroseconds, endMicroseconds: nil, succeeded: false, answeredBy: nil, exposed: isExposed,
                             startMeasured: false, latestStartMicroseconds: stoppedAt[slot.index])
            }
            let server = answer(outcome, nonce: nonce, state: state)
            // Dscacheutil reports no child interval: its start lies between the
            // scheduler's start and the observed completion. A missing interval
            // from any other API stays missing evidence.
            guard let interval else {
                guard c.request.method == .dscacheutil else {
                    return .init(startMicroseconds: slot.startMicroseconds, endMicroseconds: nil, succeeded: false, answeredBy: nil,
                                 exposed: isExposed, startMeasured: false, latestStartMicroseconds: stoppedAt[slot.index])
                }
                return .init(startMicroseconds: slot.startMicroseconds, endMicroseconds: nil, succeeded: server != nil, answeredBy: server,
                             exposed: isExposed, startMeasured: false, latestStartMicroseconds: slot.endMicroseconds)
            }
            return .init(startMicroseconds: interval.start, endMicroseconds: interval.end, succeeded: server != nil, answeredBy: server,
                         exposed: isExposed)
        }
    }
    /// Each probe's matching physical questions by destination, in slot order.
    func destinations() -> [NetworkSpikeBoundaryDestinations] {
        scheduler.slots.map { slot in
            guard let label = nonces[slot.index]?.label else { return .init() }
            let udp = capture.udpByLabel[label], tcp = capture.tcpByLabel[label]
            return .init(udpFixture: udp?.fixture ?? 0, udpOther: udp?.other ?? 0, tcpFixture: tcp?.fixture ?? 0, tcpOther: tcp?.other ?? 0)
        }
    }
    func packetTimes() -> [[Int64]] {
        scheduler.slots.map { slot in
            guard let label = nonces[slot.index]?.label else { return [] }
            let earliest = (capture.udpStampsByLabel[label] ?? []).map(fromWall)
            guard let last = capture.udpLastStampByLabel[label].map(fromWall), last > (earliest.max() ?? .min) else { return earliest }
            return earliest + [last]
        }
    }
    var probingEnded: Int64?
    /// Stops polling and waits for an in-flight poll, then drains the probes.
    /// Stops new polls, stability checks and probe launches at once, then keeps
    /// sampling capture and servicing outstanding lookups while it waits for
    /// in-flight polls, stability checks and lookups.
    func drain() throws {
        polling = false
        stabilityStopped = true
        if probingEnded == nil { probingEnded = now() }
        scheduler.stop()
        let limit = now() + 10_000_000
        try pump(while: { (!poller.idle || !stability.idle || !scheduler.drained) && now() < limit })
        try servicePolls()
        if let stable = stability.take(), !stable { baselineStable = false }
        // A poll or stability check that never finished fails cleanup; an unfinished stability check also leaves capture unverified.
        if !poller.idle { harnessFailed = true }
        if !stability.idle { harnessFailed = true; baselineStable = false }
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
    var controlsPassed = false
    func removeKey() throws -> Bool {
        guard let a = entryA else { return true }
        if RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: a.1, session: observer) != .absent {
            try store.remove(sequence: a.0, identity: a.1, channel: channel)
        }
        return try key(a.1, present: false, variant: .boundaryRemoved)
    }
    func report(cleanup: Bool) throws {
        let counts = try? capture.counts()
        let valid = counts.map { counts in
            counts.droppedPackets == 0 && counts.uninspectablePackets == 0 && !counts.interfaceSetChanged
                && !capture.indexChanged && capture.finalDrained && !(counts.tcp?.invalidatesCase ?? true) && baselineStable
        } ?? false
        let udpControl = (counts?.controlPhysicalUDPQueries ?? 0) > 0
        let unpublishedControl = capture.unpublishedControlMatches > 0
        let clean = cleanup && intact && !harnessFailed && !pollsRefused && scheduler.drained && !scheduler.exhausted
            && !(service.replacementState()?.overflowed ?? true)
        let facts = try NetworkSpikeBoundaryFacts(
            captureValid: valid, controlsValid: controlsPassed && udpControl && unpublishedControl, cleanupClean: clean,
            addBeganMicroseconds: addBegan, addReturnedMicroseconds: addReturned, keyVerifiedMicroseconds: keyVerified,
            probingEndedMicroseconds: probingEnded, polls: polls, probes: probes())
        let tcpMatched = nonces.values.contains { nonce in (capture.tcpByLabel[nonce.label].map { $0.fixture + $0.other } ?? 0) > 0 }
        for chunk in try NetworkSpikeBoundaryContext.chunked(facts, udpTimes: packetTimes(), destinations: destinations(),
                                                             timesPartial: capture.udpStampsPartial, tcpMatched: tcpMatched) {
            try channel.note(chunk)
        }
    }

    do {
        // Both controls inside the continuous capture, before any publication.
        func control(_ name: NetworkSpikeLookupName) throws {
            let nonce = try networkSpikeNonce()
            if name == .base { try capture.trackControl(nonce) } else { try capture.track(nonce) }
            // Measurement 17 runs each API; its controls use the same API as its probes.
            let session = try RootNetworkSpikeLookupSession(request: .init(owner: channel.nonce, query: nonce, name: name, method: c.request.method),
                                                            identity: identity)
            var outcome: NetworkSpikeLookupOutcome?
            let limit = now() + 5_000_000
            while outcome == nil && now() < limit { try monitor(); outcome = try session.poll(milliseconds: 10) }
            do { try session.stop() } catch { harnessFailed = true; session.abandon() }
        }
        try control(.unmatched)
        try control(.base)
        controlsPassed = routesRead

        // The guard before the add; probing starts before the add.
        _ = try RootNetworkSpikeGuard.add(guardA, channel: channel)
        let warm = now() + 1_000_000
        try pump(while: { now() < warm })
        // One probe reserved immediately before the add; its measured interval decides whether it bracketed the add.
        try pump(while: { scheduler.live >= scheduler.maximumOutstanding && now() < warm + 2_000_000 })
        if let reserved = scheduler.reserve(now: now()) { try startLookup(reserved) }
        addBegan = now()
        entryA = try store.add(slot: 0, value: .dns(configA), channel: channel)
        addReturned = now()
        guard let a = entryA, let added = addReturned else { throw RootNetworkSpikeFailure.worker }
        polling = true
        nextPoll = added
        phaseDeadline = added + NetworkSpikeBoundary.deadline

        // Until the checkpoint first passes or the deadline; then through the later boundary's window and its end check.
        try pump(while: { primary() == nil && now() < added + NetworkSpikeBoundary.deadline })
        // A poll that ended past the deadline cannot be an in-budget boundary.
        if let boundary = primary(), boundary - added <= NetworkSpikeBoundary.deadline {
            // Readiness may come up to the deadline after the add, so its window ends no later than this.
            let cap = (rule == .separated ? added + NetworkSpikeBoundary.deadline : boundary) + NetworkSpikeBoundary.window + 2_000_000
            phaseDeadline = cap
            try pump(while: {
                let later: Int64? = switch rule {
                case .consecutive: traced()?.secondaryBoundary ?? boundary
                // Readiness, or the primary once readiness can no longer come within the deadline.
                case .separated: ready ?? (now() >= added + NetworkSpikeBoundary.deadline ? boundary : nil)
                }
                guard let last = later else { return now() < cap }
                // Past the window's end with an end check in, plus one cadence so the window's probes all start.
                let endChecked = polls.contains { $0.startMicroseconds >= last + NetworkSpikeBoundary.window }
                return now() < cap && !(endChecked && now() >= last + NetworkSpikeBoundary.window + 250_000)
            })
        }
        _ = try key(a.1, present: true, variant: .boundaryPublished)
        try drain()
        let gone = try removeKey()
        intact = intact && RootNetworkSpikeGuard.observe(guardA) == .matches
        try report(cleanup: gone)
    } catch {
        try? drain()
        try? report(cleanup: false)
        throw error
    }
}
#endif
