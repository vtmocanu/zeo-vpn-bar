#if DEBUG && ZEOVPN_ROUTE_SLICE
import Darwin
import DNSPilotAdminCore
import FixtureDNSRecord
import Foundation
import PrivilegedIPC
import SessionBrokerRuntime
import SystemConfiguration
import VPNCore
@testable import ZeoVPNHelperCore

/// The opt-in DNS pilot batches of `--route-slice-cases`. `dns-pilot` needs
/// nobody. The other two each run alone, only when the person asks for that
/// one: `dns-pilot-store-restart` restarts the system's configuration daemon,
/// and `dns-pilot-sleep` waits for the person to sleep and wake the Mac.
enum RouteSlicePilotBatch: String, CaseIterable {
    case cases = "dns-pilot"
    case storeRestart = "dns-pilot-store-restart"
    case sleep = "dns-pilot-sleep"

    static func selfTest() throws {
        guard RouteSlicePilotBatch(rawValue: "dns-pilot") == .cases,
              RouteSlicePilotBatch(rawValue: "dns-pilot-store-restart") == .storeRestart,
              RouteSlicePilotBatch(rawValue: "dns-pilot-sleep") == .sleep,
              RouteSlicePilotBatch(rawValue: "dns-pilot:") == nil, RouteSlicePilotBatch(rawValue: "") == nil,
              allCases.allSatisfy({ RouteSliceReadinessEntry.parse($0.rawValue) == nil }) else { throw GuardFailure.executableUnsafe }
        try RootPilotWatch.selfTest()
        try RootPilotEndWatch.selfTest()
        try RootPilotWakeWatch.selfTest()
        try RootConfigurationDaemon.selfTest()
    }
}

/// The approval for one pilot case, written with the administrator command's
/// own store into the journey's private helper store. Takes the place of the
/// fixture activation: the partner is declared nowhere, so it must be pinned.
final class RootDNSPilot {
    /// Off for the case that starts armed without an approval.
    let approved: Bool
    private(set) var store: PilotStore?
    private(set) var subject: DNSPilotSubject?
    private(set) var uid: UInt32 = 0

    init(approved: Bool) { self.approved = approved }

    /// Before the agent connects, once the helper created its store.
    func arm(storePath: String, host: String, port: UInt16, pin: String, uid: UInt32) throws {
        guard store == nil, let profile = AuthAgentSetup.profiles[1], let serverPin = ServerPin(rawValue: pin),
              let endpoint = try? VPNEndpoint(host: host, port: Int(port)),
              let server = IPAddressLiteral(rawValue: RootDNSFixture.server), let domain = DNSDomain(rawValue: RootDNSFixture.domain),
              let subject = DNSPilotSubject(profileID: profile.id, endpoint: endpoint, serverPin: serverPin, servers: [server], domains: [domain])
        else { throw rootDNSFailure(.activation) }
        do {
            let store = try PilotStore.open(rootPath: storePath, owner: 0, create: true)
            self.store = store; self.subject = subject; self.uid = uid
            if approved { try grant([], in: store) }
        } catch { throw rootDNSFailure(.activation) }
    }

    /// Approves this case's subject, as the command does after its prompt.
    func approve(reviewed: [PilotStore.Reviewed]) throws {
        guard let store else { throw rootDNSFailure(.activation) }
        do { try grant(reviewed, in: store) } catch { throw rootDNSFailure(.activation) }
    }

    func revoke() throws {
        guard let store else { throw rootDNSFailure(.activation) }
        do { try store.revoke() } catch { throw rootDNSFailure(.activation) }
    }

    private func grant(_ reviewed: [PilotStore.Reviewed], in store: PilotStore) throws {
        let now = Int64(time(nil))
        guard let subject, let grant = DNSPilotGrant(id: UUID(), uid: uid, issuedAt: now, expiresAt: now + 15 * 60, entries: [subject])
        else { throw rootDNSFailure(.activation) }
        try store.commit(grant, reviewed: reviewed, replacing: nil, now: now)
    }
}

/// Kernel evidence for the two host routes and the guard that covers them.
/// Every address is documentation space; another route is only ever reported
/// as a closed label.
enum RootPilotEvidence {
    static let hosts = [RootDNSFixture.server, RootDNSFixture.partner].map { IPPrefix(rawValue: $0 + "/32")! }
    static var partnerPin: IPPrefix { hosts[1] }

    static func hostRows(_ routes: [KernelRoute]) -> [KernelRoute] { routes.filter { hosts.contains($0.prefix) } }

    /// What an unscoped lookup returns for each host, by path: never printed.
    static func paths() throws -> [String] {
        try hosts.map { host in
            guard let route = try? POSIXRouteTable().get(host, scope: nil) else { throw rootDNSFailure(.baseline) }
            return "\(route.prefix.rawValue) \(route.gateway) \(route.interfaceIndex)"
        }
    }

    /// The guard's own effect: with both host routes gone, the lookup for
    /// each host is answered by the guard's row itself, a reject on the
    /// loopback. No answer, or an unreadable one, proves nothing.
    static func requireBlocked(_ publication: RootDNSPublication) throws {
        let rows = try RootRouteSliceEvidence.routes(), loopback = if_nametoindex("lo0")
        guard hostRows(rows).isEmpty else { throw rootDNSFailure(.hostRoute) }
        guard loopback != 0, GuardRouteMatcher.observe(publication.guardRoute, in: rows) == .matching else { throw rootDNSFailure(.guardMismatch) }
        for host in hosts {
            guard let route = try? POSIXRouteTable().get(host, scope: nil), route.prefix == RootDNSEvidence.guardPrefix,
                  route.interfaceIndex == loopback, route.flags & UInt32(RTF_REJECT) != 0 else { throw rootDNSFailure(.guardMismatch) }
        }
    }

    static func selected(_ host: IPPrefix, tunnel: UInt32) -> RootDNSSnapshot.Selected {
        do {
            return RootDNSSnapshot.classify(try POSIXRouteTable().get(host, scope: nil)?.interfaceIndex,
                                            tunnel: tunnel, loopback: if_nametoindex("lo0"))
        } catch { return .unreadable }
    }

    /// Each host has exactly its own tunnel row and is selected there.
    static func standing(_ index: UInt32) -> Bool {
        guard let rows = try? RootRouteSliceEvidence.routes() else { return false }
        return hosts.allSatisfy { host in
            rows.filter { $0.prefix == host }.count == 1 && RootRouteSliceEvidence.tunnelRoute(host, index: index, in: rows) == .matching
                && selected(host, tunnel: index) == .tunnel
        }
    }

    static func request(_ prefix: IPPrefix, tunnel: UInt32) -> RouteRequest {
        RouteRequest(prefix: prefix, gateway: .link(index: tunnel), interfaceIndex: tunnel, scoped: false)
    }

    /// The healthy path: the guard stands, and beside it each host has
    /// exactly one row of its own, on the tunnel, and is selected there.
    static func requireHealthy(_ interface: String, _ publication: RootDNSPublication) throws -> UInt32 {
        let index = if_nametoindex(interface)
        guard index != 0 else { throw rootDNSFailure(.tunnelLost) }
        let rows = try RootRouteSliceEvidence.routes()
        guard GuardRouteMatcher.observe(publication.guardRoute, in: rows) == .matching else { throw rootDNSFailure(.guardMismatch) }
        guard standing(index) else { throw rootDNSFailure(.hostRoute) }
        try RootDNSEvidence.requireTunnelRoute(interface)
        return index
    }
}

/// One withdrawal, timed from the case's fault: when the key went, when the
/// guard went, when the partner's lookup was back on the tunnel, and when a
/// status reply first said failed. All four must come within 45 s; from then
/// on, for two revalidation intervals, every sample must read the store and
/// nothing may return; it passes only on a failed reply that arrived after
/// that hold, within a bounded tail. Pure, so the lane self-test drives it.
struct RootPilotWatch {
    static let within: Duration = .seconds(45)
    static let settle: Duration = .seconds(31)
    static let tail: Duration = .seconds(15)

    struct Sample {
        /// Nil while the store cannot be read, as during its restart: not
        /// gone, and a failure once the hold began.
        var keyPresent: Bool? = false
        var guardAbsent = true, partnerOnTunnel = true
        var state: EngineNetworkReport.DNSState? = .failed
        /// The status reply `state` came from.
        var sequence = 1
    }
    enum Verdict: Equatable { case waiting, passed, failed(RootDNSFailure) }

    let start: ContinuousClock.Instant
    private(set) var keyGone: Duration?, guardGone: Duration?, partnerBack: Duration?, reported: Duration?
    private var complete: ContinuousClock.Instant?
    /// The latest reply at the first sample at or after the hold's end.
    private var heldSequence: Int?

    init(start: ContinuousClock.Instant) { self.start = start }

    mutating func sample(_ sample: Sample, at now: ContinuousClock.Instant) -> Verdict {
        let elapsed = start.duration(to: now)
        if let complete {
            guard let keyPresent = sample.keyPresent else { return .failed(.store) }
            if keyPresent { return .failed(.reAdded) }
            guard sample.guardAbsent else { return .failed(.guardMismatch) }
            guard sample.partnerOnTunnel else { return .failed(.hostRoute) }
            guard sample.state == .failed else { return .failed(.reverted) }
            let held = complete.duration(to: now)
            guard held >= Self.settle else { return .waiting }
            guard held < Self.settle + Self.tail else { return .failed(.stale) }
            let stale = heldSequence ?? sample.sequence
            heldSequence = stale
            return sample.sequence > stale ? .passed : .waiting
        }
        guard elapsed < Self.within else { return .failed(.notFailed) }
        if sample.keyPresent == false { keyGone = keyGone ?? elapsed }
        if sample.keyPresent == true, keyGone != nil { return .failed(.reAdded) }
        if sample.guardAbsent { guardGone = guardGone ?? elapsed }
        // Only a return counts: before the guard goes, the partner may still
        // have its own route.
        if sample.partnerOnTunnel, guardGone != nil { partnerBack = partnerBack ?? elapsed }
        if sample.state == .failed { reported = reported ?? elapsed }
        if keyGone != nil, guardGone != nil, partnerBack != nil, reported != nil { complete = now }
        return .waiting
    }

    var rendered: String {
        func ms(_ value: Duration?) -> String { value.map { String(RouteSliceStatusRecorder.milliseconds($0)) } ?? "none" }
        return "key-gone-ms-\(ms(keyGone))-guard-gone-ms-\(ms(guardGone))-partner-on-tunnel-ms-\(ms(partnerBack))-failed-reported-ms-\(ms(reported))"
    }

    static func selfTest() throws {
        let t0 = ContinuousClock.now
        func run(_ samples: [(Double, Sample)]) -> (Verdict, String) {
            var watch = RootPilotWatch(start: t0), last = Verdict.waiting
            for (seconds, sample) in samples {
                last = watch.sample(sample, at: t0.advanced(by: .milliseconds(Int(seconds * 1000))))
                if last != .waiting { break }
            }
            return (last, watch.rendered)
        }
        let up = Sample(keyPresent: true, guardAbsent: false, partnerOnTunnel: true, state: .configured)
        let blocked = Sample(keyPresent: true, guardAbsent: false, partnerOnTunnel: false, state: .configured)
        let gone = Sample()
        func with(_ change: (inout Sample) -> Void) -> Sample { var sample = gone; change(&sample); return sample }
        let fresh = with { $0.sequence = 2 }
        let passed = run([(0, blocked), (5, gone), (20, gone), (36, gone), (37, fresh)])
        guard passed.0 == .passed,
              passed.1 == "key-gone-ms-5000-guard-gone-ms-5000-partner-on-tunnel-ms-5000-failed-reported-ms-5000",
              run([(0, up), (1, up)]).1.contains("partner-on-tunnel-ms-none"),
              // A reply from before the hold's end is stale, however new.
              run([(0, blocked), (5, gone), (35.9, fresh)]).0 == .waiting,
              run([(5, gone), (35.9, fresh), (36, fresh), (50.9, fresh)]).0 == .waiting,
              run([(5, gone), (36, gone), (51, fresh)]).0 == .failed(.stale),
              // A read gap: counts as nothing before the hold, fails in it.
              run([(4, with { $0.keyPresent = nil }), (5, gone), (36, gone), (37, fresh)]).0 == .passed,
              run([(5, gone), (20, with { $0.keyPresent = nil })]).0 == .failed(.store),
              run([(0, blocked), (45, gone)]).0 == .failed(.notFailed),
              run([(1, with { $0.guardAbsent = false }), (2, with { $0.guardAbsent = false; $0.keyPresent = true })]).0 == .failed(.reAdded),
              run([(5, gone), (6, with { $0.keyPresent = true })]).0 == .failed(.reAdded),
              run([(5, with { $0.keyPresent = nil }), (45, gone)]).0 == .failed(.notFailed),
              run([(5, gone), (6, with { $0.guardAbsent = false })]).0 == .failed(.guardMismatch),
              run([(5, gone), (6, with { $0.partnerOnTunnel = false })]).0 == .failed(.hostRoute),
              run([(5, gone), (6, with { $0.state = .configured })]).0 == .failed(.reverted) else { throw GuardFailure.executableUnsafe }
    }
}

/// Watches a lost include end the attempt: when each part was first seen
/// gone, whatever the outcome. Passes once every part is gone and a reply
/// named the loss; at the deadline it fails. The guard may never be gone
/// while the key is still there.
struct RootPilotEndWatch {
    struct Sample {
        var include = ProtectionRouteObservation?.some(.absent)
        var guarded = ProtectionRouteObservation?.some(.absent)
        /// Read after the guard; nil when unreadable.
        var keyPresent: Bool? = false
        var hostRoutesGone = true
        var enginePresent = false
        var interfacePresent = false
        var failure = EngineNetworkReport.Failure?.some(.routesLost)
    }
    enum Verdict: Equatable { case waiting, passed, failed(RootDNSFailure) }

    let start: ContinuousClock.Instant
    let within: Duration
    private var seen: [String: Duration] = [:]
    private var firstLoss: String?
    private(set) var last = "none"

    init(start: ContinuousClock.Instant, within: Duration) { self.start = start; self.within = within }

    static func name(_ value: ProtectionRouteObservation?) -> String {
        switch value {
        case .matching?: "matching"
        case .absent?: "absent"
        case .foreign?: "foreign"
        case nil: "unreadable"
        }
    }

    mutating func sample(_ sample: Sample, at now: ContinuousClock.Instant) -> Verdict {
        let elapsed = start.duration(to: now)
        let key = sample.keyPresent.map { $0 ? "present" : "gone" } ?? "unreadable"
        last = "include-\(Self.name(sample.include))-guard-\(Self.name(sample.guarded))-key-\(key)-host-routes-\(sample.hostRoutesGone ? "gone" : "present")"
            + "-engine-\(sample.enginePresent ? "present" : "gone")-interface-\(sample.interfacePresent ? "present" : "gone")"
            + "-failure-\(sample.failure?.rawValue ?? "none")"
        let gone = ["key": sample.keyPresent == false, "include": sample.include == .absent, "guard": sample.guarded == .absent,
                    "engine": !sample.enginePresent, "interface": !sample.interfacePresent, "reported": sample.failure == .routesLost]
        for (part, holds) in gone where holds && seen[part] == nil { seen[part] = elapsed }
        // The state in which the include was first not the attempt's own.
        if firstLoss == nil, let include = sample.include, include != .matching { firstLoss = last }
        if sample.guarded == .absent, sample.keyPresent == true { return .failed(.guardMismatch) }
        if let failure = sample.failure, failure != .routesLost { return .failed(.wrongReason) }
        // The deadline first: a clean state found at or past it is too late.
        guard elapsed < within else { return .failed(.notEnded) }
        return gone.values.allSatisfy { $0 } && sample.hostRoutesGone ? .passed : .waiting
    }

    var rendered: String {
        ["key", "include", "guard", "engine", "interface", "reported"].map { part in
            "\(part)-ms-" + (seen[part].map { String(RouteSliceStatusRecorder.milliseconds($0)) } ?? "none")
        }.joined(separator: "-")
    }
    var loss: String { firstLoss ?? "never" }

    static func selfTest() throws {
        let t0 = ContinuousClock.now
        func run(_ samples: [(Double, Sample)]) -> (Verdict, RootPilotEndWatch) {
            var watch = RootPilotEndWatch(start: t0, within: .seconds(45)), verdict = Verdict.waiting
            for (seconds, sample) in samples {
                verdict = watch.sample(sample, at: t0.advanced(by: .milliseconds(Int(seconds * 1000))))
                if verdict != .waiting { break }
            }
            return (verdict, watch)
        }
        func with(_ change: (inout Sample) -> Void) -> Sample { var sample = Sample(); change(&sample); return sample }
        let up = with { $0.include = .matching; $0.guarded = .matching; $0.keyPresent = true; $0.hostRoutesGone = false
            $0.enginePresent = true; $0.interfacePresent = true; $0.failure = nil }
        let lost = with { $0.guarded = .matching; $0.enginePresent = true; $0.interfacePresent = true; $0.failure = nil }
        let passed = run([(0, up), (2, lost), (6, Sample())])
        guard passed.0 == .passed, passed.1.rendered == "key-ms-2000-include-ms-2000-guard-ms-6000-engine-ms-6000-interface-ms-6000-reported-ms-6000",
              passed.1.loss.hasPrefix("include-absent-guard-matching-key-gone-host-routes-gone-engine-present"),
              // Up without its include, a missing reason, or any part left: never a pass.
              run([(0, up), (2, lost), (45, lost)]).0 == .failed(.notEnded),
              run([(6, with { $0.failure = nil }), (45, with { $0.failure = nil })]).0 == .failed(.notEnded),
              run([(6, with { $0.guarded = .foreign }), (7, with { $0.guarded = nil }), (45, with { $0.interfacePresent = true })]).0 == .failed(.notEnded),
              run([(0, up), (44.999, Sample())]).0 == .passed, run([(0, up), (45, Sample())]).0 == .failed(.notEnded),
              run([(6, with { $0.hostRoutesGone = false })]).0 == .waiting, run([(6, with { $0.keyPresent = nil })]).0 == .waiting,
              run([(6, with { $0.failure = .routesUnverified })]).0 == .failed(.wrongReason),
              run([(6, with { $0.keyPresent = true })]).0 == .failed(.guardMismatch),
              run([(1, with { $0.include = nil })]).1.loss == "never" else { throw GuardFailure.executableUnsafe }
    }
}

/// What every pilot case starts from and must leave behind.
private struct RootPilotBaseline {
    let evidence: RootDNSEvidence
    let protected: [String]
    let paths: [String]

    init() throws {
        evidence = try RootDNSEvidence()
        protected = try evidence.requireBaseline()
        guard RootPilotEvidence.hostRows(try RootRouteSliceEvidence.routes()).isEmpty else { throw rootDNSFailure(.baseline) }
        paths = try RootPilotEvidence.paths()
    }

    /// No key, guard, include or host row, no rendering, an engine-free
    /// journal, protected rows as found, and each host's lookup back on the
    /// path it had before the tunnel.
    /// `network` false leaves the rows and paths the host owns to
    /// `requireNetworkBack`: a sleep takes the physical network down.
    func requireRestored(_ root: String, _ failure: RootDNSFailure, network: Bool = true) throws {
        // A fresh session: the case may have restarted the store.
        try RootDNSEvidence().requireAbsent(failure)
        guard RootPilotEvidence.hostRows(try RootRouteSliceEvidence.routes()).isEmpty else { throw rootDNSFailure(failure) }
        try RootRouteSliceEvidence.requireEngineFree(root)
        if network { try requireNetworkBack(within: .zero) }
    }

    func requireNetworkBack(within window: Duration) throws {
        let deadline = ContinuousClock.now.advanced(by: window)
        while true {
            let same = RootRouteSliceEvidence.protected(try RootRouteSliceEvidence.routes()) == protected
            if same, (try? RootPilotEvidence.paths()) == paths { return }
            guard ContinuousClock.now < deadline else {
                guard same else { throw RouteSliceCaseFailure.foreignChanged }
                throw rootDNSFailure(.pathNotRestored)
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
    }

    /// Configured, with the one publication and the healthy path.
    func requireConfigured(_ recorder: RouteSliceStatusRecorder, root: String, interface: String, pid: Int32,
                           uid: UInt32) throws -> (publication: RootDNSPublication, tunnel: UInt32) {
        try evidence.awaitConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        let publication = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
        try evidence.requireOnlyKey(publication)
        return (publication, try RootPilotEvidence.requireHealthy(interface, publication))
    }

    /// Samples from `start` until the watch decides, the engine staying up
    /// with its include throughout; then no DNS record is left while up.
    func requireWithdrawn(_ name: String, from start: ContinuousClock.Instant, _ recorder: RouteSliceStatusRecorder,
                          publication: RootDNSPublication, tunnel: UInt32, reason: EngineNetworkReport.DNSDiagnosis.Failure,
                          root: String, interface: String, pid: Int32, uid: UInt32) throws {
        var watch = RootPilotWatch(start: start)
        defer { report(name + "-timing", "measured", watch.rendered) }
        sampling: while true {
            guard let process = POSIXEngineProcesses().inspect(pid), process.realUID == uid else { throw rootDNSFailure(.tunnelLost) }
            try RootDNSEvidence.requireTunnelRoute(interface)
            let latest = recorder.latest(for: interface)
            let sample = RootPilotWatch.Sample(
                keyPresent: RootDNSEvidence.keyVisible(),
                guardAbsent: try RootDNSEvidence.guardObservation(publication.guardRoute) == .absent,
                partnerOnTunnel: RootPilotEvidence.selected(RootPilotEvidence.partnerPin, tunnel: tunnel) == .tunnel,
                state: latest?.report.dns, sequence: latest?.sequence ?? 0)
            switch watch.sample(sample, at: .now) {
            case .waiting: Thread.sleep(forTimeInterval: 0.05)
            case .passed: break sampling
            case .failed(let failure): throw rootDNSFailure(failure)
            }
        }
        guard recorder.latest(for: interface)?.report.dnsDiagnosis?.failure == reason else { throw rootDNSFailure(.wrongReason) }
        try RootDNSEvidence.requireReleased(root, interface: interface, pid: pid, uid: uid)
    }

    /// Samples from `start` until the attempt ended by itself with nothing
    /// left; the first loss, every first-seen time and the last sample are
    /// reported before any failure is thrown. `ready` holds a pass back
    /// until the case's own condition is met.
    func requireEnded(_ name: String, from start: ContinuousClock.Instant, _ recorder: RouteSliceStatusRecorder,
                      publication: RootDNSPublication, interface: String, pid: Int32, uid: UInt32, within: Duration = .seconds(45),
                      ready: () throws -> Bool = { true }) throws {
        var watch = RootPilotEndWatch(start: start, within: within)
        let index = if_nametoindex(interface)
        guard index != 0 else { throw rootDNSFailure(.tunnelLost) }
        let include = RootPilotEvidence.request(RootDNSEvidence.includePrefix, tunnel: index)
        defer {
            report(name + "-first-loss", "measured", watch.loss)
            report(name + "-timing", "measured", watch.rendered)
            report(name + "-last", "measured", watch.last + "-exit-" + (recorder.ended.exit ?? "none"))
        }
        while true {
            let ready = try ready()
            let rows = try? RootRouteSliceEvidence.routes()
            let sample = RootPilotEndWatch.Sample(
                include: rows.map { ProtectionRouteMatcher.observeTunnelRoute(include, in: $0) },
                guarded: GuardRouteMatcher.observe(publication.guardRoute, in: rows),
                keyPresent: RootDNSEvidence.keyVisible(),
                hostRoutesGone: rows.map { RootPilotEvidence.hostRows($0).isEmpty } ?? false,
                enginePresent: POSIXEngineProcesses().inspect(pid)?.realUID == uid,
                interfacePresent: if_nametoindex(interface) != 0,
                failure: recorder.ended.failure)
            switch watch.sample(sample, at: .now) {
            case .passed where ready: return
            case .failed(let failure): throw rootDNSFailure(failure)
            case .passed, .waiting: Thread.sleep(forTimeInterval: 0.05)
            }
        }
    }
}

extension RootDNSEvidence {
    /// Whether any helper key is visible, through a session of its own: one
    /// from before a store restart no longer reads. Nil when unreadable.
    static func keyVisible() -> Bool? {
        guard let store = SCDynamicStoreCreate(nil, "io.github.vtmocanu.zeo-vpn-bar.lane-dns" as CFString, nil, nil) else { return nil }
        let pattern = NSRegularExpression.escapedPattern(for: ResolverKey.prefix) + ".*"
        return (SCDynamicStoreCopyKeyList(store, pattern as CFString) as? [String]).map { !$0.isEmpty }
    }
}

private func pilotJourney(_ name: String, _ reason: String, approved: Bool = true, baseline: RootPilotBaseline,
                          recorder: RouteSliceStatusRecorder,
                          afterUp: @escaping (RootDNSPilot, _ interface: String, _ root: String, _ pid: Int32, _ uid: UInt32) throws -> Void,
                          afterTeardown: ((_ root: String) throws -> Void)? = nil)
    -> RootRouteSliceJourney {
    let pilot = RootDNSPilot(approved: approved)
    var journey = RootRouteSliceJourney(caseName: name, passReason: reason, splitIncludes: [RootDNSFixture.include],
        afterUp: { interface, root, pid, uid in try afterUp(pilot, interface, root, pid, uid) },
        afterTeardown: afterTeardown ?? { root in try baseline.requireRestored(root, .residue) })
    journey.observeReply = { try recorder.observe($0) }
    journey.fixtureDNS = true
    journey.pilot = pilot
    return journey
}

/// `dns-pilot-approval`: armed without an approval. The connection stays up
/// with DNS held as not approved, nothing published and no guard or host
/// route; the helper left exactly one proposal, for this user and exactly
/// what the gateway pushed, and the administrator command's store approves
/// it and removes it.
func rootRouteSlicePilotApproval() throws -> RootRouteSliceJourney {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder()
    return pilotJourney("dns-pilot-approval", "held-not-approved-nothing-published-exact-proposal-approved-by-the-command-store",
                        approved: false, baseline: baseline, recorder: recorder) { pilot, interface, _, _, _ in
        guard let held = recorder.report(for: interface, until: .now.advanced(by: .seconds(30)), where: { $0.dnsHold != nil }),
              held.dns == .publicationHeld, held.dnsHold == .notApproved else {
            report("dns-step", "observed", recorder.diagnosis(for: interface))
            throw rootDNSFailure(.notConfigured)
        }
        let rows = try RootRouteSliceEvidence.routes()
        guard try baseline.evidence.helperKeys().isEmpty, RootPilotEvidence.hostRows(rows).isEmpty,
              !rows.contains(where: { $0.prefix == RootDNSEvidence.guardPrefix }) else { throw rootDNSFailure(.publication) }
        try RootDNSEvidence.requireTunnelRoute(interface)
        guard let store = pilot.store, let reviewed = try? store.proposals(uid: pilot.uid), reviewed.count == 1,
              reviewed[0].proposal.subject == pilot.subject else { throw rootDNSFailure(.proposal) }
        try pilot.approve(reviewed: reviewed)
        guard (try? store.proposals(uid: pilot.uid))?.isEmpty == true else { throw rootDNSFailure(.proposal) }
    }
}

/// `names-while-connected`: connected without an approval, with DNS held and
/// nothing in place. Then the agent gives the user's yes as the app does, and
/// the names must come into place on the same connection: the same process,
/// tunnel and include, the one key, the guard and both host routes. The time
/// from the signal to the agent is measured. A disconnect leaves no key, guard,
/// route or engine. The approval itself is meant to stay after a disconnect: it
/// is in the run's own helper store, and goes with the run's files.
///
/// It shows the system's own state, not that a program's lookup was answered.
func rootRouteSliceNamesWhileConnected() throws -> RootRouteSliceJourney {
    let name = "names-while-connected"
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder(), approval = RootAgentApproval()
    var journey = pilotJourney(name, "approved-names-in-place-on-the-same-connection-and-their-system-state-gone-after-it",
                               approved: false, baseline: baseline, recorder: recorder) { _, interface, root, pid, uid in
        guard let held = recorder.report(for: interface, until: .now.advanced(by: .seconds(30)), where: { $0.dnsProposal != nil }),
              held.dns == .publicationHeld, held.dnsHold == .notApproved, let proposal = held.dnsProposal else {
            report("dns-step", "observed", recorder.diagnosis(for: interface))
            throw rootDNSFailure(.proposal)
        }
        let rows = try RootRouteSliceEvidence.routes(), index = if_nametoindex(interface)
        guard try baseline.evidence.helperKeys().isEmpty, RootPilotEvidence.hostRows(rows).isEmpty,
              !rows.contains(where: { $0.prefix == RootDNSEvidence.guardPrefix }) else { throw rootDNSFailure(.publication) }
        try RootDNSEvidence.requireTunnelRoute(interface)
        guard index != 0, let before = POSIXEngineProcesses().inspect(pid), before.realUID == uid, let send = approval.send else {
            throw rootDNSFailure(.tunnelLost)
        }

        let start = ContinuousClock.now
        try send()
        let (_, tunnel) = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        report(name + "-timing", "measured", "signal-to-configured-ms-\(RouteSliceStatusRecorder.milliseconds(start.duration(to: .now)))")
        guard tunnel == index, POSIXEngineProcesses().inspect(pid)?.identity == before.identity else { throw rootDNSFailure(.tunnelLost) }
        guard recorder.report(for: interface, until: .now.advanced(by: .seconds(5)), where: {
            $0.dnsLastStart == .init(digest: proposal, end: .configured) && $0.dnsProposal == nil && $0.dnsHold == nil && $0.dns == .configured
        }) != nil else {
            report("dns-step", "observed", recorder.diagnosis(for: interface))
            throw rootDNSFailure(.wrongReason)
        }
    }
    journey.approval = approval
    return journey
}

/// `dns-pilot-route-loss`: configured with the guard and both host routes;
/// then the lane removes only the partner's host route, after re-reading it.
/// From there the partner is blocked by the guard until the helper notices,
/// which is what the timing record measures.
func rootRouteSlicePilotRouteLoss() throws -> RootRouteSliceJourney {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder()
    return pilotJourney("dns-pilot-route-loss", "healthy-guard-and-two-host-routes-then-lost-pin-withdrew-dns-and-guard-tunnel-kept-no-readd",
                        baseline: baseline, recorder: recorder) { _, interface, root, pid, uid in
        let (publication, tunnel) = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        guard try RootPilotEvidence.requireHealthy(interface, publication) == tunnel else { throw rootDNSFailure(.tunnelLost) }
        do { try POSIXRouteTable().delete(RootPilotEvidence.request(RootPilotEvidence.partnerPin, tunnel: tunnel)) }
        catch { throw rootDNSFailure(.removal) }
        let start = ContinuousClock.now
        guard !(try RootRouteSliceEvidence.routes()).contains(where: { $0.prefix == RootPilotEvidence.partnerPin }) else {
            throw rootDNSFailure(.removal)
        }
        report("dns-pilot-route-loss-partner", "measured",
               "selected-after-removal-" + RootPilotEvidence.selected(RootPilotEvidence.partnerPin, tunnel: tunnel).rawValue)
        try baseline.requireWithdrawn("dns-pilot-route-loss", from: start, recorder, publication: publication, tunnel: tunnel,
                                      reason: .routeLost, root: root, interface: interface, pid: pid, uid: uid)
    }
}

/// `dns-pilot-revoke`: configured, then the approval is revoked through the
/// administrator command's store while the VPN stays up.
func rootRouteSlicePilotRevoke() throws -> RootRouteSliceJourney {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder()
    return pilotJourney("dns-pilot-revoke", "revoked-approval-withdrew-dns-and-guard-tunnel-kept-no-readd",
                        baseline: baseline, recorder: recorder) { pilot, interface, root, pid, uid in
        let (publication, tunnel) = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        let start = ContinuousClock.now
        try pilot.revoke()
        try baseline.requireWithdrawn("dns-pilot-revoke", from: start, recorder, publication: publication, tunnel: tunnel,
                                      reason: .activationRevoked, root: root, interface: interface, pid: pid, uid: uid)
    }
}

/// `dns-pilot-include-loss`: configured, then the lane removes the split
/// include itself, after re-reading it. The VPN may not stay up without its
/// route: the helper ends the attempt, names the cause and cleans up.
func rootRouteSlicePilotIncludeLoss() throws -> RootRouteSliceJourney {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder()
    var journey = pilotJourney("dns-pilot-include-loss", "lost-include-ended-the-attempt-named-the-cause-and-left-nothing",
                               baseline: baseline, recorder: recorder) { _, interface, root, pid, uid in
        let (publication, tunnel) = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        try RootDNSEvidence.requireTunnelRoute(interface)
        do { try POSIXRouteTable().delete(RootPilotEvidence.request(RootDNSEvidence.includePrefix, tunnel: tunnel)) }
        catch { throw rootDNSFailure(.removal) }
        try baseline.requireEnded("dns-pilot-include-loss", from: .now, recorder, publication: publication, interface: interface,
                                  pid: pid, uid: uid)
    }
    journey.expectsEngineEnd = true
    return journey
}

/// `dns-pilot-store-restart`: configured, then the system's configuration
/// daemon is stopped once and restarted by launchd. The key goes with it,
/// and the new daemon flushes routes, the include among them: the attempt
/// must end visibly and leave nothing, never stay up without its route.
func rootRouteSlicePilotStoreRestart() throws -> RootRouteSliceJourney {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder()
    var journey = pilotJourney("dns-pilot-store-restart", "configuration-daemon-restarted-attempt-ended-named-the-cause-and-left-nothing",
                               baseline: baseline, recorder: recorder, afterUp: { _, interface, root, pid, uid in
        let (publication, _) = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        // Identified again right before the one signal.
        guard let daemon = RootConfigurationDaemon.current(), RootConfigurationDaemon.current() == daemon else { throw rootDNSFailure(.store) }
        let start = ContinuousClock.now
        guard kill(daemon.pid, SIGTERM) == 0 else { throw rootDNSFailure(.removal) }
        var back = false
        try baseline.requireEnded("dns-pilot-store-restart", from: start, recorder, publication: publication, interface: interface,
                                  pid: pid, uid: uid, within: .seconds(75)) {
            guard !back else { return true }
            // What is left of the 30 s bounds each launchctl too.
            let left = Duration.seconds(30) - start.duration(to: .now)
            guard left > .zero else { throw rootDNSFailure(.store) }
            guard let current = RootConfigurationDaemon.current(within: left), current != daemon else { return false }
            back = true
            report("dns-pilot-store-restart-daemon", "measured", "back-after-ms-\(RouteSliceStatusRecorder.milliseconds(start.duration(to: .now)))")
            return true
        }
    }, afterTeardown: { root in
        // The new daemon also brings the host's own rows back in its time.
        try baseline.requireRestored(root, .residue, network: false)
        try baseline.requireNetworkBack(within: .seconds(60))
    })
    journey.expectsEngineEnd = true
    return journey
}

/// The system's configuration daemon: the process launchd names for its
/// system job, running as root under launchd from Apple's own path, and the
/// only process at that path in a complete process list. Nil otherwise.
struct RootConfigurationDaemon: Equatable {
    static let label = "system/com.apple.configd"
    static let path = "/usr/libexec/configd"
    let pid: pid_t
    let startSeconds: UInt64
    let startMicroseconds: UInt64

    static func current(within limit: Duration = .seconds(5)) -> RootConfigurationDaemon? {
        guard let pid = named(within: limit) else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_uid == 0, info.pbi_ruid == 0,
              info.pbi_ppid == 1 else { return nil }
        return RootConfigurationDaemon(pid: pid, startSeconds: info.pbi_start_tvsec, startMicroseconds: info.pbi_start_tvusec)
    }

    /// The part any user can read: launchd's process ID for the job, which is
    /// the only process at the path.
    private static func named(within limit: Duration = .seconds(5)) -> pid_t? {
        guard let output = launchd(within: limit), let pid = processID(output), let everyone = allProcesses(),
              everyone.filter({ executable($0) == path }) == [pid] else { return nil }
        return pid
    }

    /// The job's own program and process ID, one level deep; nil unless each
    /// is there exactly once and the program is `path`.
    static func processID(_ output: String) -> pid_t? {
        let lines = output.split(separator: "\n").filter { $0.hasPrefix("\t") && !$0.hasPrefix("\t\t") }.map { $0.dropFirst() }
        let programs = lines.filter { $0.hasPrefix("program = ") }, pids = lines.filter { $0.hasPrefix("pid = ") }
        guard output.hasPrefix(label + " = {"), programs == ["program = " + path], pids.count == 1,
              let pid = pid_t(pids[0].dropFirst("pid = ".count)), pid > 1 else { return nil }
        return pid
    }

    /// Every process ID, or nil when the list filled its buffer and may
    /// therefore be cut short.
    private static func allProcesses() -> [pid_t]? {
        var pids = [pid_t](repeating: 0, count: 65_536)
        let capacity = Int32(pids.count * MemoryLayout<pid_t>.size)
        let bytes = proc_listpids(UInt32(PROC_ALL_PIDS), 0, &pids, capacity)
        guard bytes > 0, bytes < capacity else { return nil }
        return pids.prefix(Int(bytes) / MemoryLayout<pid_t>.size).filter { $0 > 0 }
    }

    private static func executable(_ pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// Through the broker's bounded runner, which also kills and reaps a
    /// hung or endless launchctl. Nil when it failed or no time is left.
    private static func launchd(within limit: Duration) -> String? {
        guard limit > .zero, let output = try? ToolCommand.run("/bin/launchctl", ["print", label], timeout: min(limit, .seconds(5)),
                                                                maximumBytes: 256 * 1024), output.status == .exited(0) else { return nil }
        return String(data: Data(output.stdout), encoding: .utf8)
    }

    static func selfTest() throws {
        func job(_ body: String) -> String { label + " = {\n" + body + "}\n" }
        let program = "\tprogram = " + path + "\n"
        guard processID(job(program + "\tpid = 321\n\tendpoints = {\n\t\tpid = 9\n\t}\n")) == 321,
              processID(job(program)) == nil, processID(job("\tpid = 321\n")) == nil,
              processID(job(program + "\tpid = 1\n")) == nil, processID(job(program + "\tpid = 3\n\tpid = 4\n")) == nil,
              processID(job("\tprogram = /tmp/configd\n\tpid = 321\n")) == nil,
              processID("system/other = {\n" + program + "\tpid = 321\n}\n") == nil else { throw GuardFailure.executableUnsafe }
        // Read only, on this host. Its owner and parent need root to read.
        guard named() != nil else { throw GuardFailure.executableUnsafe }
    }
}

/// What the sleep case accepts after wake: one whole state, shown by a reply
/// newer than the wake. Kept counts only once a revalidation interval has
/// passed and a later reply still says configured. What macOS renders is part
/// of the state either way: the exact ordinary resolver, or no trace of it.
/// Anything mixed, stale or unreadable at the deadline fails.
struct RootPilotWakeWatch {
    static let revalidated: Duration = .seconds(20)
    static let within: Duration = .seconds(45)

    struct Sample {
        var state: EngineNetworkReport.DNSState? = .configured
        var sequence = 2
        var keyPresent: Bool? = true
        var guarded: ProtectionRouteObservation? = .matching
        /// Both hosts on the tunnel, each through its own row.
        var healthy = true
        var partnerOnTunnel = true
        var rendered = Rendered.exact
    }
    enum Rendered { case exact, clean, other, unreadable }
    enum Verdict: Equatable { case waiting, kept, withdrawn, failed }

    let wake: ContinuousClock.Instant
    /// The latest reply when the wake was noticed.
    let wakeSequence: Int
    private var boundarySequence: Int?

    init(wake: ContinuousClock.Instant, sequence: Int) { self.wake = wake; wakeSequence = sequence }

    mutating func sample(_ sample: Sample, at now: ContinuousClock.Instant) -> Verdict {
        let elapsed = wake.duration(to: now)
        guard elapsed < Self.within else { return .failed }
        if sample.state == .failed, sample.sequence > wakeSequence, sample.keyPresent == false, sample.guarded == .absent,
           sample.partnerOnTunnel, sample.rendered == .clean { return .withdrawn }
        guard elapsed >= Self.revalidated else { return .waiting }
        let boundary = boundarySequence ?? max(sample.sequence, wakeSequence)
        boundarySequence = boundary
        guard sample.sequence > boundary, sample.state == .configured, sample.keyPresent == true, sample.guarded == .matching,
              sample.healthy, sample.rendered == .exact else { return .waiting }
        return .kept
    }

    /// Exact: one ordinary block for the domain with exactly the server on the
    /// standard port, none among the scoped queries, and the server nowhere
    /// else. The system leaves the interface name out.
    static func rendered(_ read: Result<ResolverDump, ResolverRenderingReader.Failure>, tunnel: UInt32) -> Rendered {
        guard case .success(let dump) = read else { return .unreadable }
        if RootDNSEvidence.renderingClean(dump) { return .clean }
        let blocks = RootDNSSnapshot.blocks(dump, expected: RootDNSEvidence.expectedEntry, tunnel: tunnel, loopback: if_nametoindex("lo0"))
        guard blocks.ordinary == 1, blocks.scoped == 0, blocks.serverElsewhere == 0,
              // In the whole output, scoped queries included, whatever the domain.
              dump.resolvers.filter({ $0.nameservers.contains(.ipv4(RootDNSFixture.server)) }).count == 1, let shape = blocks.shape, shape.serversExact,
              shape.port != .other, shape.interface == .none else { return .other }
        return .exact
    }

    static func selfTest() throws {
        let t0 = ContinuousClock.now
        func run(_ samples: [(Double, Sample)]) -> Verdict {
            var watch = RootPilotWakeWatch(wake: t0, sequence: 1), last = Verdict.waiting
            for (seconds, sample) in samples {
                last = watch.sample(sample, at: t0.advanced(by: .milliseconds(Int(seconds * 1000))))
                if last != .waiting { break }
            }
            return last
        }
        func with(_ change: (inout Sample) -> Void) -> Sample { var sample = Sample(); change(&sample); return sample }
        let later = with { $0.sequence = 3 }
        func gone(_ change: (inout Sample) -> Void = { _ in }) -> Sample {
            with { $0.state = .failed; $0.keyPresent = false; $0.guarded = .absent; $0.healthy = false; $0.rendered = .clean; change(&$0) }
        }
        guard run([(1, Sample()), (20, Sample()), (21, later)]) == .kept,
              run([(1, later), (19.9, later), (20, later)]) == .waiting,
              run([(3, gone())]) == .withdrawn,
              // A reply from before the wake shows nothing.
              run([(3, gone { $0.sequence = 1 }), (45, gone())]) == .failed,
              run([(3, gone { $0.keyPresent = nil })]) == .waiting, run([(3, gone { $0.guarded = nil })]) == .waiting,
              run([(3, gone { $0.guarded = .matching })]) == .waiting, run([(3, gone { $0.partnerOnTunnel = false })]) == .waiting,
              run([(20, Sample()), (21, with { $0.sequence = 3; $0.healthy = false }), (45, later)]) == .failed,
              run([(20, Sample()), (21, with { $0.sequence = 3; $0.keyPresent = nil })]) == .waiting,
              // The key stands but macOS no longer renders it, or still does
              // after the withdrawal; a later whole state counts.
              run([(20, Sample()), (21, with { $0.sequence = 3; $0.rendered = .clean }), (45, later)]) == .failed,
              run([(20, Sample()), (21, with { $0.sequence = 3; $0.rendered = .unreadable })]) == .waiting,
              run([(3, gone { $0.rendered = .exact }), (4, gone { $0.rendered = .unreadable }), (5, gone())]) == .withdrawn else {
            throw GuardFailure.executableUnsafe
        }
        func dump(_ body: String) throws -> Result<ResolverDump, ResolverRenderingReader.Failure> {
            let text = "DNS configuration\n\nresolver #1\n  nameserver[0] : 198.51.100.1\n  flags    : Request A records\n"
                + "  reach    : 0x00000002 (Reachable)\n" + body
            guard case .success(let dump) = ResolverDump.parse(Array(text.utf8)) else { throw GuardFailure.executableUnsafe }
            return .success(dump)
        }
        func block(_ domain: String, _ server: String) -> String {
            "\nresolver #2\n  domain   : \(domain)\n  nameserver[0] : \(server)\n  flags    : Supplemental, Request A records\n"
                + "  reach    : 0x00000002 (Reachable)\n"
        }
        guard rendered(try dump(""), tunnel: 9) == .clean,
              rendered(try dump(block(RootDNSFixture.domain, RootDNSFixture.server)), tunnel: 9) == .exact,
              rendered(try dump(block(RootDNSFixture.domain, "198.51.100.2")), tunnel: 9) == .other,
              rendered(try dump(block("other.fixture.test", RootDNSFixture.server)), tunnel: 9) == .other,
              // Exact, but a scoped resolver for another domain uses the server too.
              rendered(try dump(block(RootDNSFixture.domain, RootDNSFixture.server) + "\nDNS configuration (for scoped queries)\n\nresolver #1\n"
                  + "  domain   : other.fixture.test\n  nameserver[0] : \(RootDNSFixture.server)\n  if_index : 4 (en0)\n"
                  + "  flags    : Scoped, Request A records\n  reach    : 0x00000002 (Reachable)\n"), tunnel: 9) == .other else {
            throw GuardFailure.executableUnsafe
        }
    }
}

/// `dns-pilot-sleep`: configured, then the person sleeps and wakes the Mac.
/// The clocks prove the sleep: one counts it, the other does not. After wake
/// the attempt must show one whole state, verified in full: still published
/// with its guard and host routes, or withdrawn with key and guard gone.
func rootRouteSlicePilotSleep(cancellation: LaneCancellation) throws -> RootRouteSliceJourney {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder()
    guard let terminal = FileHandle(forWritingAtPath: "/dev/tty") else { throw RouteSliceCaseFailure.unavailable }
    func tell(_ text: String) { terminal.write(Data(("\n" + text + "\n").utf8)) }
    var journey = pilotJourney("dns-pilot-sleep", "slept-with-dns-published-then-one-whole-verified-state-and-clean-teardown",
                               baseline: baseline, recorder: recorder) { _, interface, root, pid, uid in
        let (publication, tunnel) = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
        let counting = ContinuousClock.now, stopping = SuspendingClock.now
        tell("Put this Mac to sleep now (Apple menu, Sleep). Wait 30 seconds, then wake it. You have 5 minutes.")
        func slept() -> Duration { counting.duration(to: .now) - stopping.duration(to: .now) }
        while slept() < .seconds(10) {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            guard counting.duration(to: .now) < .seconds(300) else { throw rootDNSFailure(.noSleep) }
            Thread.sleep(forTimeInterval: 0.25)
        }
        report("dns-pilot-sleep-length", "measured", "slept-s-\(slept().components.seconds)")
        tell("Awake. Checking for up to 45 seconds; nothing to do.")
        let wake = ContinuousClock.now, reader = ResolverRenderingReader.production()
        // On every way out, the failures included: a rendering child killed at
        // its deadline stays owned until it is reaped.
        func reaped() -> Bool {
            let limit = ContinuousClock.now.advanced(by: .seconds(5))
            while !reader.reapPending(), ContinuousClock.now < limit { usleep(5_000) }
            if reader.hasPendingChild { report("dns-step", "observed", "rendering-child-not-reaped") }
            return !reader.hasPendingChild
        }
        func check() throws {
            var watch = RootPilotWakeWatch(wake: wake, sequence: recorder.latest(for: interface)?.sequence ?? 0)
            while true {
                guard let process = POSIXEngineProcesses().inspect(pid), process.realUID == uid else { throw rootDNSFailure(.tunnelLost) }
                // Read first, so the rest of the sample is not older than it.
                let rendered = RootPilotWakeWatch.rendered(
                    reader.read(until: min(.now.advanced(by: .seconds(2)), wake.advanced(by: RootPilotWakeWatch.within))), tunnel: tunnel)
                let latest = recorder.latest(for: interface)
                let sample = RootPilotWakeWatch.Sample(
                    state: latest?.report.dns, sequence: latest?.sequence ?? 0, keyPresent: RootDNSEvidence.keyVisible(),
                    guarded: GuardRouteMatcher.observe(publication.guardRoute, in: try? RootRouteSliceEvidence.routes()),
                    healthy: RootPilotEvidence.standing(tunnel),
                    partnerOnTunnel: RootPilotEvidence.selected(RootPilotEvidence.partnerPin, tunnel: tunnel) == .tunnel,
                    rendered: rendered)
                switch watch.sample(sample, at: .now) {
                case .waiting: Thread.sleep(forTimeInterval: 0.25); continue
                case .failed:
                    report("dns-step", "observed", recorder.diagnosis(for: interface))
                    throw rootDNSFailure(.mixedAfterWake)
                case .kept:
                    guard try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid) == publication else { throw rootDNSFailure(.publication) }
                    try RootDNSEvidence().requireOnlyKey(publication)
                    guard try RootPilotEvidence.requireHealthy(interface, publication) == tunnel else { throw rootDNSFailure(.tunnelLost) }
                    report("dns-pilot-sleep-state", "measured", "still-published-same-publication")
                case .withdrawn:
                    try RootDNSEvidence.requireReleased(root, interface: interface, pid: pid, uid: uid)
                    report("dns-pilot-sleep-state", "measured", "withdrawn-key-and-guard-gone")
                }
                return
            }
        }
        do { try check() } catch {
            _ = reaped()
            throw error
        }
        guard reaped() else { throw rootDNSFailure(.residue) }
    } afterTeardown: { root in
        try baseline.requireRestored(root, .residue, network: false)
        try baseline.requireNetworkBack(within: .seconds(60))
    }
    journey.longHold = true
    return journey
}

/// The publication bound before the kill, for the later checks.
private final class RootPilotCrashState {
    var publication: RootDNSPublication?
    var root: String?
}

/// `dns-pilot-crash-recovery`: the helper is killed while DNS is published.
/// Before recovery the interface and both host routes are gone and the key
/// went with the helper, while the guard still stands and answers for both
/// the server and its partner. After startup recovery nothing is
/// left and both lookups take the path they had before the tunnel.
func rootRouteSlicePilotCrashRecovery() throws -> RootRouteSliceCrash {
    let baseline = try RootPilotBaseline(), recorder = RouteSliceStatusRecorder(), state = RootPilotCrashState()
    var crash = RootRouteSliceCrash(caseName: "dns-pilot-crash-recovery", splitIncludes: [RootDNSFixture.include],
        beforeKill: { interface, root, pid, uid in
            state.publication = try baseline.requireConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid).publication
            state.root = root
        },
        presentBeforeRecovery: {
            guard let publication = state.publication, let root = state.root else { throw rootDNSFailure(.publication) }
            let deadline = ContinuousClock.now.advanced(by: .seconds(10))
            while try !baseline.evidence.helperKeys().isEmpty && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.1) }
            guard try baseline.evidence.helperKeys().isEmpty else { throw rootDNSFailure(.keyKept) }
            try RootDNSEvidence.requireRetained(root, publication)
            guard try RootDNSEvidence.guardObservation(publication.guardRoute) == .matching else { throw rootDNSFailure(.guardMismatch) }
            // The kernel may still be taking the closed interface's rows out.
            while try !RootPilotEvidence.hostRows(RootRouteSliceEvidence.routes()).isEmpty && ContinuousClock.now < deadline {
                Thread.sleep(forTimeInterval: 0.1)
            }
            try RootPilotEvidence.requireBlocked(publication)
            report("dns-pilot-before-recovery", "measured", "host-routes-gone-guard-answers-for-server-and-partner")
            return false
        },
        afterRecovery: { root in try baseline.requireRestored(root, .recovery) })
    crash.observeReply = { try recorder.observe($0) }
    crash.fixtureDNS = true
    crash.pilot = RootDNSPilot(approved: true)
    crash.passReasonOverride = "guard-outlived-tunnel-blocking-both-hosts-then-recovery-removed-it-and-restored-both-paths"
    return crash
}
#endif
