#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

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
    /// What the schedule follows, each nil until known: C for the readiness
    /// case, or 18c's stop (the first non-configured sample plus a tail).
    enum Follow {
        case window(configuredAt: @Sendable () -> Int64?)
        case until(@Sendable () -> Int64?)
    }
    private let follow: Follow
    private let makeLookup: (NetworkSpikeLookupRequest) throws -> any RouteSliceReadinessLookup
    /// Registers each probe's nonce with the capture before its lookup launches.
    private let register: (NetworkSpikeNonce) throws -> Void
    private let lock = NSLock()
    private var lookups: [NetworkSpikeReadinessEvidence.Lookup] = []
    private var capped: Bool?
    private var skippedTicks: Int?
    /// The step that failed first, when the harness failed.
    enum FailedStep: String { case register, launch, lookup, start, cancelled }
    private var failure: FailedStep?
    private var cancelled = false
    /// Set when a lookup child could not be stopped and reaped.
    private var unreaped = false
    private var ended = false
    private let done = DispatchSemaphore(value: 0)
    private var started = false

    init(method: NetworkSpikeMethod, identity: InvokingIdentity, owner: NetworkSpikeNonce,
         follow: Follow,
         makeLookup: ((NetworkSpikeLookupRequest) throws -> any RouteSliceReadinessLookup)? = nil,
         register: @escaping (NetworkSpikeNonce) throws -> Void = { _ in }) {
        self.method = method; self.identity = identity; self.owner = owner; self.follow = follow
        self.register = register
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
    /// `skippedTicks` is nil until the schedule stopped.
    var result: (lookups: [NetworkSpikeReadinessEvidence.Lookup], capped: Bool?, failure: String?, skippedTicks: Int?) {
        lock.withLock {
            (lookups, capped, failure?.rawValue ?? (cancelled ? FailedStep.cancelled.rawValue : unreaped ? "unreaped" : nil), skippedTicks)
        }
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
        func fail(_ step: FailedStep) {
            lock.withLock { if failure == nil { failure = step } }
            // Stop reaps each child; one that cannot be confirmed is reported.
            for probe in running {
                do { try probe.session.stop() } catch { lock.withLock { unreaped = true }; probe.session.abandon() }
            }
            running.removeAll()
        }
        while true {
            if lock.withLock({ cancelled }) { fail(.cancelled); return }
            if !stopping {
                let step: NetworkSpikeReadinessSchedule.Step
                switch follow {
                case .window(let configuredAt):
                    let boundary = configuredAt()
                    step = schedule.step(now: RelayExchange.now(), running: running.count, configuredAt: boundary)
                case .until(let stopAt):
                    let stop = stopAt()
                    step = schedule.step(now: RelayExchange.now(), running: running.count, stopAt: stop)
                }
                switch step {
                case .start:
                    var step = FailedStep.register
                    do {
                        let nonce = try Self.freshNonce()
                        try register(nonce)
                        step = .launch
                        let request = try NetworkSpikeLookupRequest(owner: owner, query: nonce, name: .fixture, method: method)
                        let spawnedAt = RelayExchange.now()
                        running.append(.init(nonce: nonce, session: try makeLookup(request), spawnedAt: spawnedAt))
                    } catch {
                        if error is LookupChildUnreaped { lock.withLock { unreaped = true } }
                        fail(step); return
                    }
                case .wait: break
                case .stop(let wasCapped):
                    lock.withLock { capped = wasCapped; skippedTicks = schedule.skippedTicks }
                    stopping = true
                }
            }
            var remaining: [Running] = []
            for probe in running {
                var step = FailedStep.lookup
                do {
                    let outcome = try probe.session.poll(milliseconds: 0)
                    let checked = RelayExchange.now()
                    switch NetworkSpikeReadinessSchedule.check(outcome, spawnedAt: probe.spawnedAt, now: checked) {
                    case .pending: remaining.append(probe)
                    case .completed(let outcome):
                        try probe.session.stop()
                        step = .start
                        record(.init(nonce: probe.nonce, start: try start(of: probe, completed: checked), outcome: outcome))
                    case .expired:
                        try probe.session.stop()
                        guard probe.spawnedAt <= checked else { throw RootNetworkSpikeFailure.worker }
                        record(.init(nonce: probe.nonce, start: probe.spawnedAt...checked, outcome: .deadline))
                    }
                } catch {
                    // Stopped sessions are no-ops for the cleanup in fail().
                    fail(step); return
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
            return RouteSliceReadinessProber(method: .getaddrinfo, identity: identity, owner: owner, follow: .until { nil }) { _ in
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
        guard running.lock.withLock({ !running.stopped }), cancelled.finish(), running.lock.withLock({ running.stopped }), cancelled.result.failure != nil else { throw Failed() }
        // A creation failure after one lookup started stops that lookup.
        let first = Fake()
        let refused = prober { index in if index == 1 { return first }; throw Failed() }
        refused.start()
        try waitFor { first.lock.withLock { first.stopped } }
        guard refused.finish(), refused.result.failure == "launch" else { throw Failed() }
        // A creation failure whose child was not reaped makes cleanup incomplete.
        let attempted = NSLock()
        var tried = false
        let unreaped = prober { _ in attempted.withLock { tried = true }; throw LookupChildUnreaped() }
        unreaped.start()
        // Only after the creation ran: an earlier finish would cancel before it.
        try waitFor { attempted.withLock { tried } }
        guard !unreaped.finish(), unreaped.result.failure != nil else { throw Failed() }
        // A running lookup whose stop fails is abandoned and reported.
        let stuck = Fake(stopFails: true)
        let failing = prober { _ in stuck }
        failing.start()
        try waitFor { stuck.lock.withLock { stuck.polled } }
        guard !failing.finish(), stuck.lock.withLock({ stuck.abandoned }), failing.result.failure != nil else { throw Failed() }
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
        guard Darwin.kill(real.child.pid, 0) == 0, subprocess.finish(), subprocess.result.failure != nil,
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

    /// The pinned reply behind `sample` (same lease and attempt as the
    /// window's first record, same exchange times), for the state it showed.
    func record(for sample: NetworkSpikeProductionReadiness.StatusSample) -> RouteSliceStatusSampleLog.Record? {
        guard let interface = state.interface,
              let window = RouteSliceStatusSampleLog.observationWindow(log.snapshot.records, interface: interface,
                                                                       frozenAt: lock.withLock({ frozenAt })) else { return nil }
        return window.first { record in
            record.leaseID == window[0].leaseID && record.attemptID == window[0].attemptID
                && record.forwardedAt == sample.start && record.repliedAt == sample.end
        }
    }

    func configuredAt() -> Int64? {
        guard case .success(let samples) = samples() else { return nil }
        return samples.first(where: \.configured)?.end
    }
}

/// The egress side of one case: the preflight, the controls, the sampler
/// and the route checks, with the state grading reads after teardown.
final class RouteSliceReadinessEgressCase: @unchecked Sendable {
    let method: NetworkSpikeMethod
    let identity: InvokingIdentity
    let owner: NetworkSpikeNonce
    let policy: RouteSliceQuiescence.Policy
    /// The interception check before the case and after the final drain.
    var quiescenceBefore: RouteSliceQuiescence.Result?, quiescenceAfter: RouteSliceQuiescence.Result?
    private let lock = NSLock()
    private(set) var egress: RouteSliceReadinessEgress?
    private var finished = false
    private var finishedCleanly = false
    /// The three controls, in order: unmatched before connect, unpublished
    /// before connect, unmatched after teardown.
    private(set) var controls: [(label: String, run: (start: Int64, end: Int64, completed: Bool))] = []
    /// False once any control's lookup child was not confirmed reaped.
    private(set) var controlsReaped = true
    var routesAtStart = false, routesAtEnd = false, inventoryUnchanged = false
    var tunnelIndex: UInt32?

    /// The case's report name, for its interception records.
    let caseName: String

    init(method: NetworkSpikeMethod, identity: InvokingIdentity, owner: NetworkSpikeNonce, policy: RouteSliceQuiescence.Policy,
         caseName: String) {
        self.method = method; self.identity = identity; self.owner = owner; self.policy = policy; self.caseName = caseName
    }

    /// The interception check's result as one record: quiet, the filters
    /// seen (identity and fingerprint), or blocked.
    static func interception(_ result: RouteSliceQuiescence.Result?) -> String {
        guard let result else { return "blocked" }
        return result.filters.isEmpty ? "quiet" : "filtered-\(result.filters.count)-" + result.filters.joined(separator: ";")
    }

    /// Up, non-loopback interfaces' addresses, for the tunnel preflight.
    static func addresses() throws -> [NetworkSpikeReadinessPreflight.Address] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw RootNetworkSpikeFailure.baseline }
        defer { if let list { freeifaddrs(list) } }
        var result: [NetworkSpikeReadinessPreflight.Address] = []
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let address = entry.pointee.ifa_addr else { continue }
            let family = Int32(address.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var linkLocal = false
            if family == AF_INET6 {
                address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { v6 in
                    let bytes = withUnsafeBytes(of: v6.pointee.sin6_addr) { Array($0) }
                    linkLocal = bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
                }
            }
            let flags = entry.pointee.ifa_flags
            result.append(.init(name: String(cString: entry.pointee.ifa_name), up: flags & UInt32(IFF_UP) != 0,
                                loopback: flags & UInt32(IFF_LOOPBACK) != 0, pointToPoint: flags & UInt32(IFF_POINTOPOINT) != 0,
                                ipv4: family == AF_INET, linkLocal: linkLocal))
        }
        return result
    }

    /// The defaults and every resolver selected a captured interface.
    static func routesCovered(captured: Set<UInt32>) -> Bool {
        guard let output = try? RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]),
              let resolvers = NetworkSpikeReadinessRoutes.resolvers(output) else { return false }
        var selections: [(lookup: NetworkSpikeReadinessRoutes.Lookup, selected: UInt32?)] = []
        for lookup in [NetworkSpikeReadinessRoutes.Lookup.ipv4Default, .ipv6Default] + resolvers {
            var index: UInt32 = 0
            let status = lookup.address.withUnsafeBufferPointer {
                zeovpn_lane_readiness_route_select(lookup.family, $0.baseAddress, lookup.scope ?? 0, &index)
            }
            if status == 0 { selections.append((lookup, index)) } else if errno == ESRCH { selections.append((lookup, nil)) } else { return false }
        }
        return NetworkSpikeReadinessRoutes.covered(selections, captured: captured)
    }

    /// Before the journey starts anything: the preflight, the interception
    /// check and the egress sampler, then the two pre-publication controls.
    /// A reason when the case cannot proceed; nothing is activated then.
    func begin() -> String? {
        guard let addresses = try? Self.addresses() else { return "preflight-unreadable" }
        if NetworkSpikeReadinessPreflight.otherTunnel(addresses) { return "preflight-other-tunnel" }
        quiescenceBefore = RouteSliceQuiescence.check(policy)
        report(caseName, "interception-before", Self.interception(quiescenceBefore))
        guard quiescenceBefore != nil else { return "interception-blocked" }
        let opened: RouteSliceReadinessEgress
        do { opened = try RouteSliceReadinessEgress(owner: owner) } catch { return "egress-open" }
        lock.withLock { egress = opened }
        opened.start()
        routesAtStart = Self.routesCovered(captured: opened.capture.interfaceIndices)
        guard routesAtStart else { return "route-uncaptured" }
        // A control child not confirmed reaped stops the case at once, before
        // any further lookup or the journey; `finish` then fails the cleanup.
        control(.unmatched, opened)
        guard controlsReaped else { return "control-reap-unconfirmed" }
        control(.fixture, opened)
        guard controlsReaped else { return "control-reap-unconfirmed" }
        return nil
    }

    /// One control through the graded API, under its own nonce registered
    /// first: its lookup's interval and outcome are recorded, and grading
    /// later requires a question with that nonce inside the interval. Its
    /// child must be confirmed reaped; otherwise the case's cleanup fails.
    func control(_ name: NetworkSpikeLookupName, _ egress: RouteSliceReadinessEgress) {
        guard let nonce = try? RouteSliceReadinessProber.freshNonce() else { controls.append(("", (0, 0, false))); return }
        let start = RelayExchange.now()
        var completed = false
        func unreaped() {
            controlsReaped = false
            report("production-readiness-" + method.rawValue, "fail", "control-reap-unconfirmed")
        }
        do {
            if name == .unmatched { try egress.track(nonce) } else { try egress.trackControl(nonce) }
            let request = try NetworkSpikeLookupRequest(owner: owner, query: nonce, name: name, method: method)
            let spawnedAt = RelayExchange.now()
            let session = try RootNetworkSpikeLookupSession(request: request, identity: identity)
            // An outcome counts only when observed before the lookup deadline.
            polling: while true {
                let outcome: NetworkSpikeLookupOutcome?
                do { outcome = try session.poll(milliseconds: 10) } catch { break polling }
                switch NetworkSpikeReadinessSchedule.check(outcome, spawnedAt: spawnedAt, now: RelayExchange.now()) {
                case .pending: continue
                case .expired: break polling
                case .completed: completed = true; break polling
                }
            }
            do { try session.stop() } catch { session.abandon(); unreaped() }
        } catch is LookupChildUnreaped {
            unreaped()
        } catch {}
        controls.append((nonce.label, (start, RelayExchange.now(), completed)))
    }

    /// The controls as grading reads them: both before connect seen, and the
    /// unmatched one after teardown seen too.
    func controlsSeen(track: NetworkSpikeClockTrack, stamps: (String) -> [Int64]) -> (unmatched: Bool, unpublished: Bool) {
        guard controls.count == 3 else { return (false, false) }
        func seen(_ index: Int) -> Bool {
            let control = controls[index]
            guard !control.label.isEmpty else { return false }
            return NetworkSpikeReadinessCapture.controlSeen(.init(start: control.run.start, end: control.run.end,
                                                                  completed: control.run.completed, stamps: stamps(control.label)), track: track)
        }
        return (seen(0) && seen(2), seen(1))
    }

    /// After teardown: the end control, the sampler's end, and the route and inventory checks.
    func end() {
        guard let egress = lock.withLock({ egress }) else { return }
        control(.unmatched, egress)
        guard finish() else { return }
        quiescenceAfter = RouteSliceQuiescence.check(policy)
        report(caseName, "interception-after", Self.interception(quiescenceAfter))
        routesAtEnd = Self.routesCovered(captured: egress.capture.interfaceIndices)
        if let names = try? RootNetworkSpikeBaseline.physicalInterfaceNames() {
            inventoryUnchanged = Set(names.map { if_nametoindex($0) }) == egress.capture.interfaceIndices
        }
    }

    /// Every exit path's cleanup; true when the sampler ended and every
    /// control child was reaped. Idempotent.
    func finish() -> Bool {
        lock.withLock {
            if !finished {
                finished = true
                finishedCleanly = egress?.finish() ?? true
            }
            return finishedCleanly && controlsReaped
        }
    }

    /// The capture's wall-clock window, from its opening to the final drain,
    /// as `start-end` in microseconds since the epoch, mapped through the
    /// clock track's first and last samples.
    func window() -> String {
        guard let egress = lock.withLock({ egress }) else { return "window-unknown" }
        let evidence = egress.evidence()
        guard let first = evidence.track.samples.first, let last = evidence.track.samples.last else { return "window-unknown" }
        return "wall-\(first.wall)-\(last.wall)"
    }

    /// The egress facts, the clock verdict and each label's packets.
    /// A label whose counts do not fit is left out and fails the evidence,
    /// so other probes' exposure still grades.
    func evidence(probes labels: [String]) -> (egress: NetworkSpikeReadinessCapture.Egress, clockVerified: Bool,
                                                packets: [String: [NetworkSpikeProductionReadiness.Packet]], failure: String?,
                                                controls: (unmatched: Bool, unpublished: Bool), untimed: [String: Int]) {
        var facts = NetworkSpikeReadinessCapture.Egress()
        guard let egress = lock.withLock({ egress }) else { return (facts, false, [:], "egress-absent", (false, false), [:]) }
        let evidence = egress.evidence()
        var packets: [String: [NetworkSpikeProductionReadiness.Packet]] = [:]
        var untimed: [String: Int] = [:]
        var allMapped = true
        var failure = evidence.failure
        for label in labels {
            guard let record = evidence.labels(label) else { failure = failure ?? "capture-label"; continue }
            let reduced = NetworkSpikeReadinessCapture.packets(record, track: evidence.track)
            if !reduced.mapped { allMapped = false }
            if !reduced.packets.isEmpty { packets[label] = reduced.packets }
            if reduced.untimed > 0 { untimed[label] = reduced.untimed }
        }
        var watch = NetworkSpikeEgressWatch(captured: evidence.interfaceIndices,
                                            ignored: Set([if_nametoindex("lo0")] + (tunnelIndex.map { [$0] } ?? [])))
        watch.observe(evidence.events, overflow: evidence.monitorOverflow)
        if evidence.monitorLost { watch.lost() }
        if let counts = evidence.counts {
            facts.uninspectable = counts.uninspectablePackets
            facts.tcpIncomplete = counts.tcp?.invalidatesCase ?? true
            facts.drops = UInt64(counts.droppedPackets)
            facts.inventoryUnchanged = inventoryUnchanged && !counts.interfaceSetChanged
        }
        facts.drainGap = evidence.drainGap
        facts.finalDrained = egress.capture.finalDrained
        facts.monitorHeld = watch.held
        facts.indexChanged = evidence.indexChanged
        facts.routesCaptured = routesAtStart && routesAtEnd
        facts.quiescent = RouteSliceQuiescence.held(before: quiescenceBefore, after: quiescenceAfter)
        var clockVerified = false
        if let drained = evidence.finalDrainEnded, evidence.captureOpened <= drained {
            clockVerified = NetworkSpikeReadinessCapture.clockVerified(track: evidence.track, capture: evidence.captureOpened...drained,
                                                                       markers: evidence.markers, minimumMarkers: 2, allMapped: allMapped)
        }
        let stamps = egress.read { $0.controlStampsByLabel }
        let seen = controlsSeen(track: evidence.track, stamps: { stamps[$0] ?? [] })
        return (facts, clockVerified, packets, failure, seen, untimed)
    }
}

/// One measurement 18 case for `method`: probes from before connect, status
/// samples through the relay, receipts from the gateway, the egress capture
/// with its controls, markers and watch, and journal bookends at C, at
/// C + window and before disconnect. Returns the journey and the grading
/// step to run after it.
/// `prepare` runs before the journey: a refused preflight reports the case
/// inconclusive before anything is activated or any agent starts.
/// `stopProbes` is the cleanup for every exit path: it cancels a prober
/// still running and ends the egress sampler, and is true only when every
/// lookup child was reaped and the sampler ended.
func rootRouteSliceProductionReadiness(method: NetworkSpikeMethod, identity: InvokingIdentity, policy: RouteSliceQuiescence.Policy)
    throws -> RouteSliceReadinessBatch.Case {
    let baseline = try RootPilotBaseline()
    let observation = RouteSliceReadinessObservation()
    let owner = try RouteSliceReadinessProber.freshNonce()
    let caseName = "production-readiness-" + method.rawValue
    let egressCase = RouteSliceReadinessEgressCase(method: method, identity: identity, owner: owner, policy: policy, caseName: caseName)
    let prober = RouteSliceReadinessProber(method: method, identity: identity, owner: owner,
                                           follow: .window { observation.configuredAt() },
                                           register: { nonce in
                                               guard let egress = egressCase.egress else { throw RootNetworkSpikeFailure.worker }
                                               try egress.track(nonce)
                                           })
    var journey = RootRouteSliceJourney(caseName: caseName, passReason: nil, splitIncludes: [RootDNSFixture.include],
        afterUp: { interface, root, pid, uid in
            observation.up(at: RelayExchange.now(), interface: interface)
            egressCase.tunnelIndex = if_nametoindex(interface)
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
            let tunnel = if_nametoindex(interface), stoodFirst = tunnel != 0 && RootPilotEvidence.standing(tunnel)
            let windowEnd = c + NetworkSpikeProductionReadiness.window
            _ = wait(until: { RelayExchange.now() >= windowEnd }, deadline: .max)
            let atWindow = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            guard prober.join() else { observation.freeze(at: RelayExchange.now()); observation.refuse("prober-stuck"); return }
            let last = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            // The server and its partner each had their own tunnel route at
            // both ends of the window; without that the case is never quiet,
            // and exposure is still reported.
            if !stoodFirst || !RootPilotEvidence.standing(tunnel) { observation.refuse("host-route") }
            let until = RelayExchange.now()
            observation.freeze(at: until)
            observation.held(first == atWindow && atWindow == last, until: until)
        },
        // A leftover fails the journey; `salvage` still reports exposure.
        afterTeardown: { root in
            egressCase.end()
            try baseline.requireRestored(root, .residue)
        })
    journey.fixtureDNS = true
    journey.receipts = observation.receipts
    journey.gradeReceiptFaults = true
    journey.statusSampling = true
    journey.observeExchange = { observation.log.observe($0) }
    journey.beforeConnect = { prober.start() }
    let prepare: () throws -> Void = {
        if let reason = egressCase.begin() {
            report(caseName, "inconclusive", reason)
            throw RouteSliceMultiFailure.inconclusive
        }
    }

    // `salvage` grades after a failed journey whose probes and sampler
    // stopped cleanly: only proven exposure is reported, with the failure
    // named; anything else stays silent and the journey's failure stands.
    let grade: (_ salvage: Bool) throws -> Void = { salvage in
        let state = observation.state
        let probing = prober.result
        let receipts = observation.receipts.snapshot
        func inconclusive(_ reason: String) throws -> Never {
            if !salvage { report(caseName, "inconclusive", reason) }
            throw RouteSliceMultiFailure.inconclusive
        }
        // Incomplete evidence keeps a case from quiet but never hides
        // exposure the remaining evidence proves.
        var incomplete: [String] = salvage ? ["journey-failed"] : []
        if let refusal = state.refusal { incomplete.append(refusal) }
        if let step = probing.failure { incomplete.append("prober-failed-" + step) }
        if probing.capped != false { incomplete.append("probing-capped") }
        if state.publicationsHeld != true { incomplete.append("publication-changed") }
        let samples: [NetworkSpikeProductionReadiness.StatusSample]
        switch observation.samples() {
        case .success(let value): samples = value
        case .failure(let refusal): try inconclusive("status-" + refusal.rawValue)
        }
        let egress = egressCase.evidence(probes: probing.lookups.map(\.nonce.label))
        if let failure = egress.failure { incomplete.append("egress-" + failure) }
        let probes: [NetworkSpikeProductionReadiness.Probe]
        let built = NetworkSpikeReadinessEvidence.probes(probing.lookups, receipts: receipts.receipts.map(\.nonce),
                                                         exhausted: receipts.exhausted, logClean: receipts.ended && !receipts.malformed,
                                                         packets: egress.packets)
        probes = built.probes
        if let refusal = built.refusal { incomplete.append("receipts-" + refusal.rawValue) }
        let facts = NetworkSpikeProductionReadiness.Facts(added: nil, samples: samples, probes: probes,
            unmatchedControlSeen: egress.controls.unmatched, unpublishedControlSeen: egress.controls.unpublished,
            egressCovered: egress.egress.covered && egress.failure == nil, clockVerified: egress.clockVerified,
            cleanupClean: egressCase.controlsReaped, observedUntil: state.observedUntil ?? .min)
        let result = NetworkSpikeProductionReadiness.grade(facts)
        // Numbers behind the shortfalls; they set no verdict.
        if !salvage { report(caseName, "coverage", readinessCoverage(result, lookups: probing.lookups.count, skipped: probing.skippedTicks)) }
        if result.verdict != .exposed, salvage || !incomplete.isEmpty { try inconclusive(incomplete.joined(separator: "+")) }
        // Quiet here still needs the socket filter's log for exactly this
        // window, which the session reads: until it does, the case is
        // inconclusive and its window is reported for that check.
        if result.verdict == .quiet {
            report(caseName, "quiet-pending-filter-log", egressCase.window())
            throw RouteSliceMultiFailure.inconclusive
        }
        report(caseName, result.verdict.rawValue, (result.shortfalls.map(\.rawValue) + incomplete).joined(separator: "+"))
        switch result.verdict {
        case .quiet: throw RouteSliceMultiFailure.inconclusive
        case .exposed: throw RouteSliceMultiFailure.exposed
        case .inconclusive: throw RouteSliceMultiFailure.inconclusive
        }
    }
    return .init(prepare: prepare, journey: journey, stop: { let probes = prober.finish(); return egressCase.finish() && probes },
                 grade: { try grade(false) }, salvage: {
                     do { try grade(true) } catch RouteSliceMultiFailure.exposed { return true } catch {}
                     return false
                 })
}

/// One readiness case's coverage as a record: times in microseconds.
private func readinessCoverage(_ result: NetworkSpikeProductionReadiness.Report, lookups: Int, skipped: Int?) -> String {
    func text(_ value: Int64?) -> String { value.map(String.init) ?? "none" }
    var parts: [String] = []
    if let coverage = result.coverage {
        parts = ["longest-pause-\(coverage.pauses.longest)", "pauses-over-limit-\(coverage.pauses.overLimit)",
                 "closing-offset-" + text(coverage.closingOffset), "backed-\(coverage.backedProbes)",
                 "first-backed-" + text(coverage.firstBackedOffset)]
    }
    return (parts + ["placed-\(result.placedProbes)", "lookups-\(lookups)", "skipped-ticks-" + (skipped.map(String.init) ?? "unknown")])
        .joined(separator: "+")
}

/// Measurement 18's batch: one case per requested API, each graded, the
/// batch's result the worst of them.
enum RouteSliceReadinessBatch {
    struct Case {
        let prepare: () throws -> Void
        let journey: RootRouteSliceJourney
        let stop: () -> Bool
        let grade: () throws -> Void
        /// After a failed journey: reports exposure the evidence proves; true then.
        let salvage: () -> Bool
    }

    /// One case: preparation, then the journey, then cleanup on every path
    /// and the grade only after a clean stop. A cleanup failure outranks
    /// the case's own error and stops the batch. A failed journey whose
    /// cleanup was clean still reports proven exposure, then its failure
    /// stands (a grade-kind failure becomes exposed).
    static func run(prepare: () throws -> Void, journey: () throws -> Void, stop: () -> Bool, grade: () throws -> Void,
                    salvage: () -> Bool = { false }, cleanupFailed: () -> Void) throws {
        do { try prepare() } catch {
            guard stop() else { cleanupFailed(); throw RouteSliceMultiFailure.setup }
            throw error
        }
        do { try journey() } catch {
            guard stop() else { cleanupFailed(); throw RouteSliceMultiFailure.setup }
            let exposed = salvage()
            if exposed, let failure = error as? RouteSliceMultiFailure, failure == .inconclusive { throw RouteSliceMultiFailure.exposed }
            throw error
        }
        guard stop() else { cleanupFailed(); throw RouteSliceMultiFailure.setup }
        try grade()
    }

    /// Every case runs; an exposed or inconclusive grade moves on to the
    /// next one, any other failure stops the batch. Exposed outranks
    /// inconclusive.
    static func all<Item>(_ items: [Item], _ body: (Item) throws -> Void) throws {
        var worst: RouteSliceMultiFailure?
        for item in items {
            do { try body(item) } catch let failure as RouteSliceMultiFailure where failure == .exposed || failure == .inconclusive {
                if worst != .exposed { worst = failure }
            }
        }
        if let worst { throw worst }
    }

    static func selfTest() throws {
        struct Failed: Error {}
        var steps: [String] = []
        func step(_ name: String, _ error: Error? = nil) throws { steps.append(name); if let error { throw error } }
        // A refused preparation runs no journey and no grade, and still stops.
        do {
            try run(prepare: { try step("prepare", RouteSliceMultiFailure.inconclusive) }, journey: { try step("journey") },
                    stop: { steps.append("stop"); return true }, grade: { try step("grade") }, cleanupFailed: { steps.append("cleanup") })
            throw Failed()
        } catch RouteSliceMultiFailure.inconclusive {}
        guard steps == ["prepare", "stop"] else { throw Failed() }
        steps = []
        try run(prepare: { try step("prepare") }, journey: { try step("journey") }, stop: { steps.append("stop"); return true },
                grade: { try step("grade") }, cleanupFailed: { steps.append("cleanup") })
        guard steps == ["prepare", "journey", "stop", "grade"] else { throw Failed() }
        steps = []
        do {
            try run(prepare: {}, journey: {}, stop: { false }, grade: { try step("grade") }, cleanupFailed: { steps.append("cleanup") })
            throw Failed()
        } catch RouteSliceMultiFailure.setup {}
        guard steps == ["cleanup"] else { throw Failed() }
        // A refused preparation whose cleanup fails stops the batch, not just the case.
        steps = []
        do {
            try run(prepare: { throw RouteSliceMultiFailure.inconclusive }, journey: { try step("journey") }, stop: { false },
                    grade: { try step("grade") }, cleanupFailed: { steps.append("cleanup") })
            throw Failed()
        } catch RouteSliceMultiFailure.setup {}
        guard steps == ["cleanup"] else { throw Failed() }
        // A failed journey with a clean stop salvages exposure, then its failure stands.
        struct JourneyFailed: Error {}
        steps = []
        do {
            try run(prepare: {}, journey: { try step("journey", JourneyFailed()) }, stop: { steps.append("stop"); return true },
                    grade: { try step("grade") }, salvage: { steps.append("salvage"); return true }, cleanupFailed: { steps.append("cleanup") })
            throw Failed()
        } catch is JourneyFailed {}
        guard steps == ["journey", "stop", "salvage"] else { throw Failed() }
        do {
            try run(prepare: {}, journey: { throw RouteSliceMultiFailure.inconclusive }, stop: { true }, grade: {},
                    salvage: { true }, cleanupFailed: {})
            throw Failed()
        } catch RouteSliceMultiFailure.exposed {}
        // No salvage after a refused preparation or an unclean stop.
        steps = []
        _ = try? run(prepare: { throw RouteSliceMultiFailure.inconclusive }, journey: {}, stop: { true }, grade: {},
                     salvage: { steps.append("salvage"); return true }, cleanupFailed: {})
        _ = try? run(prepare: {}, journey: { throw JourneyFailed() }, stop: { false }, grade: {},
                     salvage: { steps.append("salvage"); return true }, cleanupFailed: {})
        guard steps.isEmpty else { throw Failed() }
        // The interception records name what the check saw.
        guard RouteSliceReadinessEgressCase.interception(nil) == "blocked",
              RouteSliceReadinessEgressCase.interception(.init(filters: [])) == "quiet",
              RouteSliceReadinessEgressCase.interception(.init(filters: ["a|b/T|f", "c|d/U|g"])) == "filtered-2-a|b/T|f;c|d/U|g"
        else { throw Failed() }
        // Every case runs; the worst grade wins; other failures stop.
        func batch(_ outcomes: [RouteSliceMultiFailure?]) -> (ran: Int, thrown: RouteSliceMultiFailure?) {
            var ran = 0
            do {
                try all(outcomes) { outcome in ran += 1; if let outcome { throw outcome } }
                return (ran, nil)
            } catch let failure as RouteSliceMultiFailure { return (ran, failure) } catch { return (ran, nil) }
        }
        guard batch([.inconclusive, .exposed, nil]) == (3, .exposed), batch([.exposed, .inconclusive]) == (2, .exposed),
              batch([nil, .inconclusive, nil]) == (3, .inconclusive), batch([nil, nil]) == (2, nil),
              batch([.inconclusive, .setup, nil]) == (2, .setup) else { throw Failed() }
    }
}
#endif
