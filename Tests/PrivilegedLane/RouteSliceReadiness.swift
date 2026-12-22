#if DEBUG && ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

/// Measurement 18's batch entry. Dormant: the lane refuses it until the
/// capture, clock alignment and pre-publication controls land, because a
/// grade without them would not be evidence either way.
enum RouteSliceReadinessEntry {
    static let enabled = false
    static let methods: [NetworkSpikeMethod] = [.getaddrinfo, .dscacheutil, .multiResolver]

    /// `production-readiness:<api>[,<api>...]`, each API at most once.
    static func parse(_ argument: String) -> [NetworkSpikeMethod]? {
        let prefix = "production-readiness:"
        guard argument.hasPrefix(prefix) else { return nil }
        var selected: [NetworkSpikeMethod] = []
        for name in argument.dropFirst(prefix.count).split(separator: ",", omittingEmptySubsequences: false) {
            guard let method = methods.first(where: { $0.rawValue == name }), !selected.contains(method) else { return nil }
            selected.append(method)
        }
        return selected.isEmpty ? nil : selected
    }

    static func selfTest() throws {
        guard !enabled,
              parse("production-readiness:getaddrinfo") == [.getaddrinfo],
              parse("production-readiness:multiResolver,dscacheutil") == [.multiResolver, .dscacheutil],
              parse("production-readiness:") == nil, parse("production-readiness:getaddrinfo,") == nil,
              parse("production-readiness:getaddrinfo,getaddrinfo") == nil, parse("production-readiness:bindBypass") == nil,
              parse("dns-readback-drift") == nil else { throw GuardFailure.executableUnsafe }
    }
}

/// One running fixture lookup, as the prober drives it.
protocol RouteSliceReadinessLookup: AnyObject {
    var childInterval: (start: Int64, end: Int64)? { get }
    func poll(milliseconds: Int32) throws -> NetworkSpikeLookupOutcome?
    /// Confirms termination and reaping, or throws.
    func stop() throws
    func abandon()
}
extension RootNetworkSpikeLookupSession: RouteSliceReadinessLookup {}

/// One case's fixture lookups: a thread that follows the schedule, runs each
/// probe as the invoking user and records its nonce, start and outcome.
final class RouteSliceReadinessProber: @unchecked Sendable {
    private let method: NetworkSpikeMethod
    private let identity: InvokingIdentity
    private let owner: NetworkSpikeNonce
    private let configuredAt: @Sendable () -> Int64?
    private let makeLookup: (NetworkSpikeLookupRequest) throws -> any RouteSliceReadinessLookup
    private let lock = NSLock()
    private var lookups: [NetworkSpikeReadinessEvidence.Lookup] = []
    private var capped: Bool?
    private var failed = false
    private var cancelled = false
    /// Set when a lookup child could not be stopped and reaped.
    private var unreaped = false
    private var ended = false
    private let done = DispatchSemaphore(value: 0)
    private var started = false

    init(method: NetworkSpikeMethod, identity: InvokingIdentity, owner: NetworkSpikeNonce,
         configuredAt: @escaping @Sendable () -> Int64?,
         makeLookup: ((NetworkSpikeLookupRequest) throws -> any RouteSliceReadinessLookup)? = nil) {
        self.method = method; self.identity = identity; self.owner = owner; self.configuredAt = configuredAt
        self.makeLookup = makeLookup ?? { try RootNetworkSpikeLookupSession(request: $0, identity: identity) }
    }

    func start() {
        lock.withLock { started = true }
        Thread { self.run(); self.lock.withLock { self.ended = true }; self.done.signal() }.start()
    }

    func cancel() { lock.withLock { cancelled = true } }

    /// True when the thread ended within `timeout` with every lookup child
    /// reaped; a prober never started counts as ended.
    func join(timeout: DispatchTimeInterval = .seconds(15)) -> Bool {
        guard lock.withLock({ started }) else { return true }
        guard done.wait(timeout: .now() + timeout) == .success else { cancel(); return false }
        done.signal()
        return lock.withLock { !unreaped }
    }

    /// Every exit path's cleanup: a prober still running is cancelled; true
    /// only when it ended and reaped every child it spawned.
    func finish() -> Bool {
        if !lock.withLock({ ended }) { cancel() }
        return join()
    }

    /// The lookups, whether the schedule stopped capped (nil if it never stopped), and any harness failure.
    var result: (lookups: [NetworkSpikeReadinessEvidence.Lookup], capped: Bool?, failed: Bool) {
        lock.withLock { (lookups, capped, failed || cancelled || unreaped) }
    }

    private struct Running {
        let nonce: NetworkSpikeNonce
        let session: any RouteSliceReadinessLookup
        let spawnedAt: Int64
    }

    private func run() {
        var schedule = NetworkSpikeReadinessSchedule()
        var running: [Running] = []
        var stopping = false
        func record(_ lookup: NetworkSpikeReadinessEvidence.Lookup) { lock.withLock { lookups.append(lookup) } }
        func fail() {
            lock.withLock { failed = true }
            // Stop reaps each child; one that cannot be confirmed is reported.
            for probe in running {
                do { try probe.session.stop() } catch { lock.withLock { unreaped = true }; probe.session.abandon() }
            }
            running.removeAll()
        }
        while true {
            if lock.withLock({ cancelled }) { fail(); return }
            if !stopping {
                switch schedule.step(now: RelayExchange.now(), running: running.count, configuredAt: configuredAt()) {
                case .start:
                    do {
                        let nonce = try Self.freshNonce()
                        let request = try NetworkSpikeLookupRequest(owner: owner, query: nonce, name: .fixture, method: method)
                        let spawnedAt = RelayExchange.now()
                        running.append(.init(nonce: nonce, session: try makeLookup(request), spawnedAt: spawnedAt))
                    } catch {
                        if error is LookupChildUnreaped { lock.withLock { unreaped = true } }
                        fail(); return
                    }
                case .wait: break
                case .stop(let wasCapped):
                    lock.withLock { capped = wasCapped }
                    stopping = true
                }
            }
            var remaining: [Running] = []
            for probe in running {
                do {
                    let outcome = try probe.session.poll(milliseconds: 0)
                    let checked = RelayExchange.now()
                    switch NetworkSpikeReadinessSchedule.check(outcome, spawnedAt: probe.spawnedAt, now: checked) {
                    case .pending: remaining.append(probe)
                    case .completed(let outcome):
                        try probe.session.stop()
                        record(.init(nonce: probe.nonce, start: try start(of: probe, completed: checked), outcome: outcome))
                    case .expired:
                        try probe.session.stop()
                        guard probe.spawnedAt <= checked else { throw RootNetworkSpikeFailure.worker }
                        record(.init(nonce: probe.nonce, start: probe.spawnedAt...checked, outcome: .deadline))
                    }
                } catch {
                    // Stopped sessions are no-ops for the cleanup in fail().
                    fail(); return
                }
            }
            running = remaining
            if stopping && running.isEmpty { return }
            Thread.sleep(forTimeInterval: 0.005)
        }
    }

    /// A measured start where the API reports one; dscacheutil's start is
    /// bounded by the spawn and the observed completion. A measured API
    /// that did not report its start leaves the lookup without an outcome.
    private func start(of probe: Running, completed: Int64) throws -> ClosedRange<Int64> {
        if method == .dscacheutil {
            guard probe.spawnedAt <= completed else { throw RootNetworkSpikeFailure.worker }
            return probe.spawnedAt...completed
        }
        guard let interval = probe.session.childInterval, interval.start >= probe.spawnedAt, interval.start <= completed else {
            throw RootNetworkSpikeFailure.worker
        }
        return interval.start...interval.start
    }

    /// Cleanup on cancellation and failure, with fake lookups: every running
    /// lookup is stopped, and an unconfirmed reap makes `finish` false.
    static func selfTest() throws {
        struct Failed: Error {}
        final class Fake: RouteSliceReadinessLookup, @unchecked Sendable {
            let lock = NSLock()
            var stopped = false, abandoned = false, polled = false
            let stopFails: Bool
            init(stopFails: Bool = false) { self.stopFails = stopFails }
            var childInterval: (start: Int64, end: Int64)? { nil }
            func poll(milliseconds: Int32) throws -> NetworkSpikeLookupOutcome? { lock.withLock { polled = true }; return nil }
            func stop() throws { if stopFails { throw Failed() }; lock.withLock { stopped = true } }
            func abandon() { lock.withLock { abandoned = true } }
        }
        let identity = InvokingIdentity(uid: 501, gid: 20)
        let owner = try freshNonce()
        func prober(_ make: @escaping (Int) throws -> any RouteSliceReadinessLookup) -> RouteSliceReadinessProber {
            let counter = NSLock()
            var made = 0
            return RouteSliceReadinessProber(method: .getaddrinfo, identity: identity, owner: owner, configuredAt: { nil }) { _ in
                let index = counter.withLock { made += 1; return made }
                return try make(index)
            }
        }
        func waitFor(_ condition: () -> Bool) throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while !condition() { guard ContinuousClock.now < deadline else { throw Failed() }; Thread.sleep(forTimeInterval: 0.005) }
        }
        // Cancelled with a lookup still running: it is stopped and reaped.
        let running = Fake()
        let cancelled = prober { _ in running }
        cancelled.start()
        try waitFor { running.lock.withLock { running.polled } }
        guard running.lock.withLock({ !running.stopped }), cancelled.finish(), running.lock.withLock({ running.stopped }), cancelled.result.failed else { throw Failed() }
        // A creation failure after one lookup started stops that lookup.
        let first = Fake()
        let refused = prober { index in if index == 1 { return first }; throw Failed() }
        refused.start()
        try waitFor { first.lock.withLock { first.stopped } }
        guard refused.finish(), refused.result.failed else { throw Failed() }
        // A creation failure whose child was not reaped makes cleanup incomplete.
        let attempted = NSLock()
        var tried = false
        let unreaped = prober { _ in attempted.withLock { tried = true }; throw LookupChildUnreaped() }
        unreaped.start()
        // Only after the creation ran: an earlier finish would cancel before it.
        try waitFor { attempted.withLock { tried } }
        guard !unreaped.finish(), unreaped.result.failed else { throw Failed() }
        // A running lookup whose stop fails is abandoned and reported.
        let stuck = Fake(stopFails: true)
        let failing = prober { _ in stuck }
        failing.start()
        try waitFor { stuck.lock.withLock { stuck.polled } }
        guard !failing.finish(), stuck.lock.withLock({ stuck.abandoned }), failing.result.failed else { throw Failed() }
        // A real subprocess: cancellation with it running terminates and reaps it.
        final class Process: RouteSliceReadinessLookup, @unchecked Sendable {
            let child: LaneChild
            let lock = NSLock()
            var polled = false
            init() throws {
                var pid: pid_t = 0
                let arguments: [UnsafeMutablePointer<CChar>?] = [strdup("/bin/sleep"), strdup("30"), nil]
                defer { arguments.forEach { free($0) } }
                // Default dispositions and an empty mask, so the cooperative SIGTERM is what ends it.
                var attributes: posix_spawnattr_t?
                guard posix_spawnattr_init(&attributes) == 0 else { throw Failed() }
                defer { posix_spawnattr_destroy(&attributes) }
                var all = sigset_t(), none = sigset_t()
                sigfillset(&all); sigemptyset(&none)
                guard posix_spawnattr_setsigdefault(&attributes, &all) == 0, posix_spawnattr_setsigmask(&attributes, &none) == 0,
                      posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK)) == 0,
                      posix_spawn(&pid, "/bin/sleep", nil, &attributes, arguments, nil) == 0, pid > 0 else { throw Failed() }
                child = LaneChild(pid: pid)
            }
            var childInterval: (start: Int64, end: Int64)? { nil }
            func poll(milliseconds: Int32) throws -> NetworkSpikeLookupOutcome? {
                lock.withLock { polled = true }
                guard try child.poll() == nil else { throw Failed() }
                return nil
            }
            func stop() throws { _ = try child.stop(grace: .seconds(1)) }
            func abandon() { _ = try? child.killAndReap() }
        }
        let real = try Process()
        let subprocess = prober { _ in real }
        // Fallback cleanup after the assertions, whichever way they end: stop
        // the prober, then reap the child if it is still owned.
        defer {
            _ = subprocess.finish()
            _ = try? real.child.killAndReap()
        }
        subprocess.start()
        try waitFor { real.lock.withLock { real.polled } }
        guard Darwin.kill(real.child.pid, 0) == 0, subprocess.finish(), subprocess.result.failed,
              let outcome = try real.child.poll(), outcome.signal == SIGTERM, !outcome.forced else { throw Failed() }
        // Reaped: the pid is no longer this process's child.
        var status: Int32 = 0
        guard waitpid(real.child.pid, &status, WNOHANG) == -1, errno == ECHILD else { throw Failed() }
        // A prober never started is clean.
        guard prober({ _ in Fake() }).finish() else { throw Failed() }
    }

    static func freshNonce() throws -> NetworkSpikeNonce {
        var bytes = [UInt8](repeating: 0, count: 8)
        arc4random_buf(&bytes, bytes.count)
        return try NetworkSpikeNonce(hex: bytes.map { String(format: "%02x", $0) }.joined())
    }
}

/// What one case's up phase established, for grading after teardown.
final class RouteSliceReadinessObservation: @unchecked Sendable {
    let log = RouteSliceStatusSampleLog()
    let receipts = FixtureReceiptLog()
    private let lock = NSLock()
    private var upAt: Int64?
    private var interface: String?
    private var publicationsHeld: Bool?
    private var observedUntil: Int64?
    private var refusal: String?
    /// The observation's end, set before disconnect: later replies (the
    /// teardown's) are not evidence for the measured window.
    private var frozenAt: Int64?

    func up(at: Int64, interface: String) { lock.withLock { upAt = at; self.interface = interface } }
    func freeze(at: Int64) { lock.withLock { if frozenAt == nil { frozenAt = at } } }
    func held(_ held: Bool, until: Int64) { lock.withLock { publicationsHeld = held; observedUntil = until } }
    func refuse(_ reason: String) { lock.withLock { if refusal == nil { refusal = reason } } }
    var state: (upAt: Int64?, interface: String?, publicationsHeld: Bool?, observedUntil: Int64?, refusal: String?) {
        lock.withLock { (upAt, interface, publicationsHeld, observedUntil, refusal) }
    }

    /// The up window's samples: records from the first up reply on, pinned
    /// to its lease and attempt; C is the end of the first configured one.
    func samples() -> Result<[NetworkSpikeProductionReadiness.StatusSample], RouteSliceStatusSampleLog.Refusal> {
        let snapshot = log.snapshot
        guard let interface = state.interface else { return .failure(.empty) }
        guard let window = RouteSliceStatusSampleLog.observationWindow(snapshot.records, interface: interface,
                                                                       frozenAt: lock.withLock({ frozenAt })) else {
            return .failure(.empty)
        }
        return RouteSliceStatusSampleLog.samples(window, unreadable: snapshot.unreadable, leaseID: window[0].leaseID,
                                                 attemptID: window[0].attemptID, interface: interface)
    }

    func configuredAt() -> Int64? {
        guard case .success(let samples) = samples() else { return nil }
        return samples.first(where: \.configured)?.end
    }
}

/// One measurement 18 case for `method`: probes from before connect, status
/// samples through the relay, receipts from the gateway, and journal
/// bookends at C, at C + window and before disconnect. Returns the journey
/// and the grading step to run after it.
/// `stopProbes` is the prober's cleanup for every exit path: it cancels a
/// prober still running and is true only when every lookup child was reaped.
func rootRouteSliceProductionReadiness(method: NetworkSpikeMethod, identity: InvokingIdentity)
    throws -> (journey: RootRouteSliceJourney, stopProbes: () -> Bool, grade: () throws -> Void) {
    guard RouteSliceReadinessEntry.enabled else { throw GuardFailure.executableUnsafe }
    let evidence = try RootDNSEvidence()
    _ = try evidence.requireBaseline()
    let observation = RouteSliceReadinessObservation()
    let prober = RouteSliceReadinessProber(method: method, identity: identity, owner: try RouteSliceReadinessProber.freshNonce(),
                                           configuredAt: { observation.configuredAt() })
    let caseName = "production-readiness-" + method.rawValue
    var journey = RootRouteSliceJourney(caseName: caseName, passReason: nil, splitIncludes: [RootDNSFixture.include],
        afterUp: { interface, root, pid, uid in
            observation.up(at: RelayExchange.now(), interface: interface)
            func wait(until condition: () -> Bool, deadline: Int64) -> Bool {
                while !condition() {
                    guard RelayExchange.now() < deadline else { return false }
                    Thread.sleep(forTimeInterval: 0.01)
                }
                return true
            }
            // C, from the pinned samples, within 30 s of up.
            var boundary: Int64?
            guard wait(until: { boundary = observation.configuredAt(); return boundary != nil },
                       deadline: RelayExchange.now() + 30_000_000), let c = boundary else {
                observation.freeze(at: RelayExchange.now())
                observation.refuse("not-configured"); prober.cancel(); return
            }
            let first = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            let windowEnd = c + NetworkSpikeProductionReadiness.window
            _ = wait(until: { RelayExchange.now() >= windowEnd }, deadline: .max)
            let atWindow = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            guard prober.join() else { observation.freeze(at: RelayExchange.now()); observation.refuse("prober-stuck"); return }
            let last = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            let until = RelayExchange.now()
            observation.freeze(at: until)
            observation.held(first == atWindow && atWindow == last, until: until)
        },
        afterTeardown: { _ in })
    journey.fixtureDNS = true
    journey.receipts = observation.receipts
    journey.statusSampling = true
    journey.observeExchange = { observation.log.observe($0) }
    journey.beforeConnect = { prober.start() }

    let grade: () throws -> Void = {
        let state = observation.state
        let probing = prober.result
        let receipts = observation.receipts.snapshot
        func inconclusive(_ reason: String) throws -> Never {
            report(caseName, "inconclusive", reason)
            throw RouteSliceMultiFailure.inconclusive
        }
        if let refusal = state.refusal { try inconclusive(refusal) }
        guard !probing.failed else { try inconclusive("prober-failed") }
        guard probing.capped == false else { try inconclusive("probing-capped") }
        guard state.publicationsHeld == true, let until = state.observedUntil else { try inconclusive("publication-changed") }
        let samples: [NetworkSpikeProductionReadiness.StatusSample]
        switch observation.samples() {
        case .success(let value): samples = value
        case .failure(let refusal): try inconclusive("status-" + refusal.rawValue)
        }
        let probes: [NetworkSpikeProductionReadiness.Probe]
        switch NetworkSpikeReadinessEvidence.probes(probing.lookups, receipts: receipts.receipts.map(\.nonce),
                                                    exhausted: receipts.exhausted, logClean: receipts.ended && !receipts.malformed) {
        case .success(let value): probes = value
        case .failure(let refusal): try inconclusive("receipts-" + refusal.rawValue)
        }
        // Capture, clock alignment and controls arrive with the enabled entry.
        let facts = NetworkSpikeProductionReadiness.Facts(added: nil, samples: samples, probes: probes, unmatchedControlSeen: false,
            unpublishedControlSeen: false, egressCovered: false, clockVerified: false, cleanupClean: true, observedUntil: until)
        let result = NetworkSpikeProductionReadiness.grade(facts)
        report(caseName, result.verdict.rawValue, result.shortfalls.map(\.rawValue).joined(separator: "+"))
        switch result.verdict {
        case .quiet: return
        case .exposed: throw RouteSliceMultiFailure.report
        case .inconclusive: throw RouteSliceMultiFailure.inconclusive
        }
    }
    return (journey, { prober.finish() }, grade)
}
#endif
