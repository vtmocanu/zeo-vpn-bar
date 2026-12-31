#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

/// The standalone route-slice test lane (PRD #4 S7). It is a separate build,
/// compiled with `ZEOVPN_ROUTE_SLICE` into its own scratch path and staged
/// from its own path, so the normal lane never carries slice code and never
/// runs its cases. It spawns the lane's own helper driver directly and never
/// installs or registers the helper.
let laneRouteSliceBuild: Bool = {
#if ZEOVPN_ROUTE_SLICE
    true
#else
    false
#endif
}()

enum RouteSliceLaneGate {
    /// Entry roles a route-slice build refuses: every case outside S7. Child
    /// roles that only a parent case launches (the helper driver, the auth and
    /// live agents, the survivor, the lookup client) and the desktop self-test
    /// stay available; none of them is a case on its own. The lookup client
    /// there authenticates its root lane parent and accepts only the fixed
    /// fixture request.
    static let normalOnly: Set<LaneRole> = [
        .rootCases, .live, .liveTemplate, .publicPin, .routeStability, .isolationProbe,
        .networkSpike, .networkSpikePlan, .networkSpikePromptControl, .networkSpikeProgressControl,
        .networkSpikeVerify, .networkSpikeCleanup, .networkSpikeWorker,
    ]

    /// The S7 role exists only in a route-slice build; the normal-only roles
    /// only in a normal one.
    static func allowed(_ role: LaneRole, routeSliceBuild: Bool) -> Bool {
        if role == .routeSliceCases { return routeSliceBuild }
        return !(routeSliceBuild && normalOnly.contains(role))
    }

    static func selfTest() throws {
        for role in [LaneRole.rootCases, .live, .networkSpike, .networkSpikeWorker, .publicPin, .routeStability] {
            guard allowed(role, routeSliceBuild: false), !allowed(role, routeSliceBuild: true) else { throw GuardFailure.executableUnsafe }
        }
        guard allowed(.routeSliceCases, routeSliceBuild: true), !allowed(.routeSliceCases, routeSliceBuild: false) else {
            throw GuardFailure.executableUnsafe
        }
        for role in [LaneRole.helperKillDriver, .authAgent, .liveAgent, .selfTest, .survivor, .networkSpikeClient] {
            guard allowed(role, routeSliceBuild: true), allowed(role, routeSliceBuild: false) else { throw GuardFailure.executableUnsafe }
        }
        // The lookup client admitted in both builds takes only its build's requests.
        let nonce = try NetworkSpikeNonce(hex: "0123456789abcdef")
        for method in [NetworkSpikeMethod.getaddrinfo, .multiResolver] {
            let fixture = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .fixture, method: method)
            let base = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .base, method: method)
            guard networkSpikeClientAccepts(fixture, routeSliceBuild: true), !networkSpikeClientAccepts(fixture, routeSliceBuild: false),
                  networkSpikeClientAccepts(base, routeSliceBuild: false), !networkSpikeClientAccepts(base, routeSliceBuild: true)
            else { throw GuardFailure.executableUnsafe }
            // The unmatched control is the route-slice build's one other
            // request; the other non-fixture names stay refused there.
            let unmatched = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .unmatched, method: method)
            guard networkSpikeClientAccepts(unmatched, routeSliceBuild: true), networkSpikeClientAccepts(unmatched, routeSliceBuild: false)
            else { throw GuardFailure.executableUnsafe }
            for name in [NetworkSpikeLookupName.nested, .short] {
                let other = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: name, method: method)
                guard !networkSpikeClientAccepts(other, routeSliceBuild: true) else { throw GuardFailure.executableUnsafe }
            }
        }
        // The unmatched control runs only through the graded APIs: never a
        // raw socket in the route-slice build.
        let bypass = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: .unmatched, method: .bindBypass)
        guard !networkSpikeClientAccepts(bypass, routeSliceBuild: true) else { throw GuardFailure.executableUnsafe }
        for build in [true, false] {
            let request = try NetworkSpikeLookupRequest(owner: nonce, query: nonce, name: build ? .fixture : .base, method: .dscacheutil)
            guard !networkSpikeClientAccepts(request, routeSliceBuild: build) else { throw GuardFailure.executableUnsafe }
        }
        // This binary's own mode decides the entry gate.
        guard allowed(.routeSliceCases, routeSliceBuild: laneRouteSliceBuild) == laneRouteSliceBuild else { throw GuardFailure.executableUnsafe }
        try journalControls()
#if ZEOVPN_ROUTE_SLICE
        try RootDNSDriftWatch.selfTest()
        try RootDNSSnapshotSeries.selfTest()
        try RootDNSActivation.selfTest()
        try RouteSliceReadinessEntry.selfTest()
        try RouteSliceReadinessProber.selfTest()
        try RouteSliceQuiescence.selfTest()
        try RouteSliceReadinessBatch.selfTest()
        try RouteSliceStatusRecorder.selfTest()
        try RouteSliceReadinessEgress.selfTest()
        try RouteSliceDriftFault.selfTest()
        try RouteSlicePilotBatch.selfTest()
        try BoundCheckPlan.selfTest()
        try LeaveOutTable.selfTest()
        try LeaveOutOutcome.selfTest()
        try LaterLocalNetwork.selfTest()
        try TunnelCount.selfTest()
        try FrozenVPNTiming.selfTest()
#endif
        // Only a case's own grade ends as clean. Whatever a cleanup throws does not.
        guard routeSliceCleanEnding(RouteSliceMultiFailure.inconclusive)
                == .init(status: "inconclusive", reason: "case-inconclusive-owned-resource-cleanup-complete", exit: 75),
              routeSliceCleanEnding(RouteSliceMultiFailure.exposed)
                == .init(status: "exposed", reason: "case-exposed-owned-resource-cleanup-complete", exit: 70),
              routeSliceCleanEnding(RouteSliceMultiFailure.caseFailed)
                == .init(status: "fail", reason: "case-failed-owned-resource-cleanup-complete", exit: 70),
              [RouteSliceMultiFailure.routes, .foreignChanged, .setup, .journal].allSatisfy({ routeSliceCleanEnding($0) == nil }),
              routeSliceCleanEnding(RouteSliceCaseFailure.unavailable) == nil,
              routeSliceCleanEnding(RootRunFailure.interrupted) == nil,
              routeSliceCleanEnding(RootJourneyFailure.engineTeardown) == nil,
              routeSliceCleanEnding(RootResourceFailure.interfaceRemains) == nil,
              ![0, 69, 70, 77, 130].contains(routeSliceInconclusiveExit) else { throw GuardFailure.executableUnsafe }
        // The feth address selector is closed, and stays root-only.
        guard zeovpn_lane_feth_address_id(4096, 1, 3) == -1, errno == EINVAL,
              zeovpn_lane_feth_address_id(4096, 1, -1) == -1, errno == EINVAL else { throw GuardFailure.executableUnsafe }
        if getuid() != 0 {
            for id: Int32 in [1, 2] {
                guard zeovpn_lane_feth_address_id(4096, 1, id) == -1, errno == EPERM else { throw GuardFailure.executableUnsafe }
            }
        }
    }

    /// The written schema version is read from the bytes, not the decoded
    /// snapshot: an engine-free journal from the production encoder reads as
    /// written v2 in either build, though a route-slice build decodes it as v5.
    static func journalControls() throws {
        let engineFree = LeaseJournalSnapshot(schemaVersion: LeaseJournalSnapshot.currentSchemaVersion, mode: .active,
                                              leases: [], tombstones: [])
        let bytes = try LeaseJournalCodec.encode(engineFree)
        let (written, snapshot) = try RootRouteSliceEvidence.evidence(bytes)
        guard written == 2, snapshot.leases.isEmpty, snapshot.quarantinedIdentities.isEmpty,
              snapshot.schemaVersion == LeaseJournalSnapshot.currentSchemaVersion else { throw GuardFailure.executableUnsafe }
        // A non-integer or missing version is refused, never read as a version.
        for text in [#"{"schemaVersion":"2"}"#, #"{"schemaVersion":2.5}"#, #"{"schemaVersion":true}"#, #"{}"#] {
            do { _ = try RootRouteSliceEvidence.evidence(Data(text.utf8)); throw GuardFailure.executableUnsafe }
            catch RouteSliceCaseFailure.journal {}
        }
    }
}

/// Lets a case ask its connected agent for the user's yes to the names.
final class RootAgentApproval {
    /// Set once the tunnel is up.
    var send: (() throws -> Void)?
}

/// What one S7 case adds to the synthetic journey: the split includes the
/// fixture pushes, and checks once the tunnel is up (with the live runner's
/// pid and UID) and after teardown. Each check gets the lane files root.
struct RootRouteSliceJourney {
    let caseName: String
    /// Nil when the case reports its own pass after checks beyond the journey.
    let passReason: String?
    let splitIncludes: [String]
    let afterUp: (_ interface: String, _ root: String, _ pid: Int32, _ uid: UInt32) throws -> Void
    let afterTeardown: (_ root: String) throws -> Void
    /// Sees each helper reply the relay forwards (the live case's hook).
    var observeReply: (@Sendable (Data) throws -> Void)? = nil
    /// The host addresses the owned utun must carry once up.
    var hostAddresses = [IPAddressLiteral(rawValue: "192.0.2.10")!]
    /// M3 D3c: the gateway pushes slot A's DNS, the helper gets the resolver
    /// store and guard table, and the lane writes the activation record.
    var fixtureDNS = false
#if ZEOVPN_ROUTE_SLICE
    /// Beside `fixtureDNS`: a pilot approval authorizes the pushed DNS in
    /// place of the activation record.
    var pilot: RootDNSPilot? = nil
#endif
    /// Measurement 18 only, beside `fixtureDNS`: the gateway answers slot A's
    /// DNS inside the tunnel and this log, the channel's only reader once the
    /// tunnel is up, records its receipts.
    var receipts: FixtureReceiptLog? = nil
    /// The helper itself ends the attempt during `afterUp`: the agent must
    /// then fail on its own, instead of being told to stop.
    var expectsEngineEnd = false
    /// The agent, relay and gateway may stay for the ten minutes a case that
    /// waits for the person needs, instead of two to three.
    var longHold = false
    /// Measurement 18: a malformed receipt log (its reader ended) is left to
    /// the grade, which keeps it from quiet without hiding exposure. A
    /// reader that never ended still fails the journey.
    var gradeReceiptFaults = false
    /// Measurement 18: runs after the helper is active (and publication
    /// armed) and the relay serves, before the agent is told to connect.
    var beforeConnect: (() throws -> Void)? = nil
    /// Measurement 18: the agent samples `engine.status` every 10 ms once
    /// connected, and the relay reports each timed exchange here.
    var statusSampling = false
    var observeExchange: (@Sendable (RelayExchange) throws -> Void)? = nil
    /// The agent approves the waiting names when the case asks for it.
    var approval: RootAgentApproval? = nil
}

/// The route outcome from the journey's own authenticated `engine.status`
/// replies while up: the bounded network report and the interface it names.
/// Request bytes, capabilities and lease identifiers are never kept.
final class RouteSliceStatusRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: (interface: String, report: EngineNetworkReport)?
    /// How many up reports were recorded: a later one is a fresh reply.
    private var sequence = 0
    /// For the diagnosis only: successful status replies of any state, and
    /// per interface the latest up reply (its network report, if any) and
    /// when it came, so another interface's reply never hides it.
    private var statusReplies = 0
    /// From a reply of any state: the network failure, and the exit reason.
    private var networkFailure: EngineNetworkReport.Failure?
    private var exit: String?
    var ended: (failure: EngineNetworkReport.Failure?, exit: String?) { lock.withLock { (networkFailure, exit) } }
    private var upByInterface: [String: (report: EngineNetworkReport?, at: ContinuousClock.Instant)] = [:]
    func observe(_ body: Data) throws {
        let response = try WireEnvelopeCodec.decodeResponseFrame(body)
        guard response.operation == .engineStatus, case .success(let result) = response.body else { return }
        let status = try ResultPayloadDecoders.decodeEngineStatus(result, routeSlice: true)
        record(up: status.engineState == .up, interface: status.interfaceName?.rawValue, report: status.network)
        lock.withLock {
            if let failure = status.network?.failure { networkFailure = failure }
            if status.engineState == .exited { exit = status.exitReason?.rawValue ?? "stopped" }
        }
    }
    /// One decoded status reply.
    func record(up: Bool, interface: String?, report: EngineNetworkReport?, at now: ContinuousClock.Instant = .now) {
        lock.withLock {
            statusReplies += 1
            guard up, let interface else { return }
            upByInterface[interface] = (report, now)
            if let report { latest = (interface, report); sequence += 1 }
        }
    }
    /// What the replies showed, for a DNS case that never saw `configured`:
    /// no up reply naming `interface`, its latest up reply carrying no
    /// network report or no DNS state, or a DNS state other than
    /// `configured`; with the reply counts, the reply's age, and the
    /// report's DNS state, network failure, plan presence, not-applied
    /// counts and skip reasons. Domains, servers and addresses are never
    /// included.
    func diagnosis(for interface: String, now: ContinuousClock.Instant = .now) -> String {
        lock.withLock {
            let counts = "status-replies-\(statusReplies)-up-interfaces-\(upByInterface.count)"
            guard let reply = upByInterface[interface] else { return "no-matching-status-reply-" + counts }
            let age = "-age-ms-\(Self.milliseconds(now - reply.at))"
            guard let report = reply.report else { return "reply-without-dns-state-" + counts + age + "-network-report-absent" }
            let kind = report.dns == nil ? "reply-without-dns-state-" : "dns-state-not-configured-"
            return kind + counts + age + "-" + Self.render(report)
        }
    }
    /// Every diagnosis kind, the per-interface reply, durations in whole
    /// milliseconds, and the stage label.
    static func selfTest() throws {
        func report(_ dns: EngineNetworkReport.DNSState?) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0,
                                    failure: nil, dns: dns)
        }
        let start = ContinuousClock.now
        let recorder = RouteSliceStatusRecorder()
        guard recorder.diagnosis(for: "utun9") == "no-matching-status-reply-status-replies-0-up-interfaces-0" else { throw LaneMessageError.ioFailure }
        // A matching up reply without a network report, then another
        // interface's report and a reply that is not up: still the matching
        // reply, without DNS state.
        recorder.record(up: true, interface: "utun9", report: nil, at: start)
        recorder.record(up: true, interface: "utun8", report: try report(.notApplied), at: start)
        recorder.record(up: false, interface: nil, report: nil, at: start)
        guard recorder.diagnosis(for: "utun9", now: start + .milliseconds(250))
                == "reply-without-dns-state-status-replies-3-up-interfaces-2-age-ms-250-network-report-absent",
              recorder.latest(for: "utun9") == nil
        else { throw LaneMessageError.ioFailure }
        recorder.record(up: true, interface: "utun9", report: try report(nil), at: start)
        guard recorder.diagnosis(for: "utun9", now: start)
                .hasPrefix("reply-without-dns-state-status-replies-4-up-interfaces-2-age-ms-0-dns-none-network-failure-none")
        else { throw LaneMessageError.ioFailure }
        // A matching report with a DNS state, then another interface's
        // report: the matching one still answers.
        recorder.record(up: true, interface: "utun9", report: try report(.notApplied), at: start)
        recorder.record(up: true, interface: "utun8", report: try report(nil), at: start)
        guard recorder.diagnosis(for: "utun9", now: start)
                == "dns-state-not-configured-status-replies-6-up-interfaces-2-age-ms-0-dns-notApplied-network-failure-none-plan-none"
                   + "-servers-not-applied-0-domains-not-applied-0-skipped-domains-none-diagnosis-none",
              milliseconds(.milliseconds(1_234)) == 1_234, milliseconds(.seconds(61)) == 61_000,
              RootDNSFailure.notConfigured.laneLabel == "RootDNSFailure.notConfigured"
        else { throw LaneMessageError.ioFailure }
        // A failed readiness: the failure, the add, every count and the
        // last poll's reasons in wire order.
        let failed = try EngineNetworkReport.DNSDiagnosis(failure: .notReady, added: true, gradedPolls: 9, evidenceMisses: 2,
                                                          ungradedPolls: 1, lastPoll: .failed([.notRendered, .serverRouteElsewhere]))
        let unpolled = try EngineNetworkReport.DNSDiagnosis(failure: .foreignGuard, added: false, gradedPolls: 0, evidenceMisses: 0,
                                                            ungradedPolls: 0, lastPoll: .none)
        guard render(failed) == "failure-notReady-added-yes-graded-9-evidence-misses-2-ungraded-1-last-poll-notRendered+serverRouteElsewhere",
              render(unpolled) == "failure-foreignGuard-added-no-graded-0-evidence-misses-0-ungraded-0-last-poll-none",
              render(try EngineNetworkReport.DNSDiagnosis(failure: nil, added: true, gradedPolls: 3, evidenceMisses: 0, ungradedPolls: 0,
                                                          lastPoll: .passed)).hasSuffix("-last-poll-passed")
        else { throw LaneMessageError.ioFailure }
    }
    static func milliseconds(_ duration: Duration) -> Int64 {
        duration.components.seconds * 1_000 + duration.components.attoseconds / 1_000_000_000_000_000
    }
    static func render(_ report: EngineNetworkReport) -> String {
        let reasons = report.dnsSkippedDomains.map(\.reason.rawValue).joined(separator: "+")
        return "dns-\(report.dns?.rawValue ?? "none")-network-failure-\(report.failure?.rawValue ?? "none")"
            + "-plan-\(report.dnsPlan == nil ? "none" : "present")-servers-not-applied-\(report.dnsServersNotApplied)"
            + "-domains-not-applied-\(report.dnsDomainsNotApplied)-skipped-domains-\(reasons.isEmpty ? "none" : reasons)"
            + "-diagnosis-" + render(report.dnsDiagnosis)
    }
    /// The DNS diagnosis (M3 D3c): the first failure, whether the add
    /// happened, the poll counts and the last graded poll's reasons.
    static func render(_ diagnosis: EngineNetworkReport.DNSDiagnosis?) -> String {
        guard let diagnosis else { return "none" }
        let last = switch diagnosis.lastPoll {
        case .none: "none"
        case .passed: "passed"
        case .failed(let reasons): reasons.map(\.rawValue).joined(separator: "+")
        }
        return "failure-\(diagnosis.failure?.rawValue ?? "none")-added-\(diagnosis.added ? "yes" : "no")"
            + "-graded-\(diagnosis.gradedPolls)-evidence-misses-\(diagnosis.evidenceMisses)-ungraded-\(diagnosis.ungradedPolls)"
            + "-last-poll-\(last)"
    }
    /// The latest up report for `interface` and its sequence number, now.
    func latest(for interface: String) -> (sequence: Int, report: EngineNetworkReport)? {
        lock.withLock { latest.flatMap { $0.interface == interface ? (sequence, $0.report) : nil } }
    }
    /// The first up report for `interface` that `holds`, waiting until `deadline`.
    func report(for interface: String, until deadline: ContinuousClock.Instant,
                where holds: (EngineNetworkReport) -> Bool) -> EngineNetworkReport? {
        while true {
            if let value = latest(for: interface), holds(value.report) { return value.report }
            guard ContinuousClock.now < deadline else { return nil }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }
    /// The latest report for `interface`, waiting until `deadline`.
    func report(for interface: String, until deadline: ContinuousClock.Instant) -> EngineNetworkReport? {
        while true {
            if let value = lock.withLock({ latest }), value.interface == interface { return value.report }
            guard ContinuousClock.now < deadline else { return nil }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }
}

enum RouteSliceCaseFailure: String, Error {
    case baseline, routesMissing, routesUnexpected, routesRemained, journal, foreignChanged, unavailable
}

/// The lane's exit status for an inconclusive route-slice run: nonzero and
/// distinct from a pass (0), a failure (70), a guard refusal (77), an
/// interruption (130) and a blocked or unrestored run (69).
let routeSliceInconclusiveExit: Int32 = 75

/// The lane's last record and exit status when a case graded itself and
/// everything was cleaned up. Nil for every other error, a failed cleanup
/// included: a cleanup throws its own error in place of the case's.
struct RouteSliceCleanEnding: Equatable {
    let status: String
    let reason: String
    let exit: Int32
}
func routeSliceCleanEnding(_ error: any Error) -> RouteSliceCleanEnding? {
    switch error as? RouteSliceMultiFailure {
    case .exposed: .init(status: "exposed", reason: "case-exposed-owned-resource-cleanup-complete", exit: 70)
    case .caseFailed: .init(status: "fail", reason: "case-failed-owned-resource-cleanup-complete", exit: 70)
    case .inconclusive: .init(status: "inconclusive", reason: "case-inconclusive-owned-resource-cleanup-complete", exit: routeSliceInconclusiveExit)
    default: nil
    }
}

/// Kernel and journal evidence for the S7 cases, from the production route
/// reader. IPv4 documentation prefixes only.
enum RootRouteSliceEvidence {
    static let includes = ["198.51.100.0/24", "203.0.113.0/24"]
    static var prefixes: [IPPrefix] { includes.compactMap(IPPrefix.init(rawValue:)) }

    static func routes() throws -> [KernelRoute] {
        do { return try POSIXRouteTable().routes(of: .ipv4) } catch { throw RouteSliceCaseFailure.unavailable }
    }
    /// The slice's tunnel route for `prefix` on the utun at `index`, judged by
    /// the production matcher (exact semantic flags, only the kernel-added
    /// RTF_PRCLONING allowed on a network route).
    static func tunnelRoute(_ prefix: IPPrefix, index: UInt32, in rows: [KernelRoute]) -> ProtectionRouteObservation {
        ProtectionRouteMatcher.observeTunnelRoute(.init(prefix: prefix, gateway: .link(index: index), interfaceIndex: index, scoped: false), in: rows)
    }
    /// Every row for a fixture prefix, whatever its owner.
    static func fixtureRows(_ routes: [KernelRoute]) -> [KernelRoute] { routes.filter { prefixes.contains($0.prefix) } }
    /// Default routes and every marked row outside the fixture prefixes: what
    /// the case must leave exactly as it found it.
    static func protected(_ routes: [KernelRoute]) -> [String] {
        routes.filter { $0.prefix.length == 0 || ($0.hasProtocolMarker && !prefixes.contains($0.prefix)) }
            .map { "\($0.prefix.rawValue) \($0.gateway) \($0.interfaceIndex) \($0.flags)" }.sorted()
    }
    /// Exactly one row per fixture prefix, each the slice's tunnel route on
    /// the live utun by the production matcher.
    static func requireTunnelRoutes(_ interface: String) throws {
        let index = if_nametoindex(interface)
        guard index != 0 else { throw RouteSliceCaseFailure.routesMissing }
        let rows = fixtureRows(try routes())
        for prefix in prefixes {
            guard rows.filter({ $0.prefix == prefix }).count == 1 else { throw RouteSliceCaseFailure.routesMissing }
            guard tunnelRoute(prefix, index: index, in: rows) == .matching else { throw RouteSliceCaseFailure.routesUnexpected }
        }
    }
    /// The journal through the bounded, ownership-checked lane reader: the
    /// schema version written on disk, and the validated snapshot, both from
    /// the same bytes. The decoder normalizes older versions to the build's
    /// current one, so only the on-disk value can show what was written.
    static func journal(_ root: String) throws -> (written: Int, snapshot: LeaseJournalSnapshot) {
        do { return try evidence(readOwnedLaneJournalBytes(root)) } catch { throw RouteSliceCaseFailure.journal }
    }
    static func evidence(_ data: Data) throws -> (written: Int, snapshot: LeaseJournalSnapshot) {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let number = object["schemaVersion"] as? NSNumber, CFGetTypeID(number) == CFNumberGetTypeID(),
              let written = Int(exactly: number.doubleValue) else { throw RouteSliceCaseFailure.journal }
        return (written, try LeaseJournalCodec.decode(data))
    }
    /// While up: schema v5 with exactly one lease, whose engine names this
    /// runner (pid and UID) and this utun's unit.
    static func requireLiveEngine(_ root: String, interface: String, pid: Int32, uid: UInt32) throws {
        let (written, snapshot) = try journal(root)
        let engines = snapshot.leases.compactMap(\.engine)
        guard written == 5, snapshot.leases.count == 1, engines.count == 1, let engine = engines.first,
              "utun\(engine.interfaceUnit)" == interface, engine.processID == pid, engine.engineUID == uid,
              snapshot.quarantinedIdentities.isEmpty else { throw RouteSliceCaseFailure.journal }
    }
    /// After teardown: engine-free v2, no engine record and no quarantine.
    static func requireEngineFree(_ root: String) throws {
        let (written, snapshot) = try journal(root)
        guard written == 2, snapshot.leases.allSatisfy({ $0.engine == nil }),
              snapshot.quarantinedIdentities.isEmpty else { throw RouteSliceCaseFailure.journal }
    }
}

/// `network-apply-remove`: the fixture pushes both documentation includes;
/// once the tunnel is up a fresh dump shows exactly one row per prefix, each
/// the slice's tunnel route on the owned utun by the production matcher, and
/// the v5 journal names this lease's engine with the live runner and utun.
/// After a clean disconnect no row remains for either prefix and the journal
/// is engine-free v2 without quarantine. The preservation check covers only
/// default routes and marked rows outside the fixture prefixes; it makes no
/// claim about any specific foreign route.
func rootRouteSliceApplyRemove() throws -> RootRouteSliceJourney {
    let before = try RootRouteSliceEvidence.routes()
    guard RootRouteSliceEvidence.fixtureRows(before).isEmpty else { throw RouteSliceCaseFailure.baseline }
    let protected = RootRouteSliceEvidence.protected(before)
    return .init(caseName: "network-apply-remove",
        passReason: "tunnel-routes-applied-on-up-removed-on-disconnect-journal-v2-defaults-and-marked-rows-unchanged",
        splitIncludes: RootRouteSliceEvidence.includes,
        afterUp: { interface, root, pid, uid in
            try RootRouteSliceEvidence.requireTunnelRoutes(interface)
            try RootRouteSliceEvidence.requireLiveEngine(root, interface: interface, pid: pid, uid: uid)
        },
        afterTeardown: { root in
            let after = try RootRouteSliceEvidence.routes()
            guard RootRouteSliceEvidence.fixtureRows(after).isEmpty else { throw RouteSliceCaseFailure.routesRemained }
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard RootRouteSliceEvidence.protected(after) == protected else { throw RouteSliceCaseFailure.foreignChanged }
        })
}

/// `network-apply-remove-ipv6`: the fixture pushes only 2001:db8:1::/64,
/// with the IPv6 tunnel assignment 2001:db8::10/64. Once up, the utun
/// carries 192.0.2.10/32 and 2001:db8::10/128, the journey's own
/// engine.status report shows one installed route, no protection route and
/// no skips (so not familyUnavailable), and a fresh IPv6 dump shows exactly
/// one row for the prefix, the slice's tunnel route on the owned utun by the
/// production matcher, and no row for either IPv4 fixture prefix; the live
/// journal is v5. A missing report, a skip of the IPv6 include (with its
/// reason) and unexpected counts are reported separately. After disconnect
/// no row for the prefix or the IPv4 fixture prefixes remains, the utun is gone, the journal is engine-free v2
/// without quarantine, and defaults and marked rows of both families are
/// unchanged. Host IPv6 connectivity is not required. DNS is untouched.
/// Both-family evidence for the IPv6 S7 cases.
enum RootRouteSliceIPv6Evidence {
    static let prefix = IPPrefix(rawValue: "2001:db8:1::/64")!
    static let hostAddresses = [IPAddressLiteral(rawValue: "192.0.2.10")!, IPAddressLiteral(rawValue: "2001:db8::10")!]
    static func both() throws -> [KernelRoute] {
        do { return try POSIXRouteTable().routes(of: .ipv4) + POSIXRouteTable().routes(of: .ipv6) }
        catch { throw RouteSliceCaseFailure.unavailable }
    }
    /// Defaults and marked rows of both families outside every fixture prefix.
    static func protected(_ routes: [KernelRoute]) -> [String] {
        routes.filter { $0.prefix.length == 0 || ($0.hasProtocolMarker && $0.prefix != prefix && !RootRouteSliceEvidence.prefixes.contains($0.prefix)) }
            .map { "\($0.prefix.rawValue) \($0.gateway) \($0.interfaceIndex) \($0.flags)" }.sorted()
    }
    /// No IPv6 fixture row and no IPv4 fixture row.
    static func requireBaseline(_ routes: [KernelRoute]) throws {
        guard !routes.contains(where: { $0.prefix == prefix }), RootRouteSliceEvidence.fixtureRows(routes).isEmpty else {
            throw RouteSliceCaseFailure.baseline
        }
    }
    /// Exactly one IPv6 row for the prefix, the slice's tunnel route on the
    /// live utun by the production matcher, and no IPv4 fixture row.
    static func requireTunnelRoute(_ interface: String) throws {
        let index = if_nametoindex(interface)
        guard index != 0 else { throw RouteSliceCaseFailure.routesMissing }
        let snapshot = try both()
        guard RootRouteSliceEvidence.fixtureRows(snapshot).isEmpty else { throw RouteSliceCaseFailure.routesUnexpected }
        let rows = snapshot.filter { $0.prefix == prefix }
        guard rows.count == 1 else { throw RouteSliceCaseFailure.routesMissing }
        guard RootRouteSliceEvidence.tunnelRoute(prefix, index: index, in: rows) == .matching else { throw RouteSliceCaseFailure.routesUnexpected }
    }
}

func rootRouteSliceApplyRemoveIPv6() throws -> RootRouteSliceJourney {
    let prefix = RootRouteSliceIPv6Evidence.prefix
    func both() throws -> [KernelRoute] { try RootRouteSliceIPv6Evidence.both() }
    func protected(_ routes: [KernelRoute]) -> [String] { RootRouteSliceIPv6Evidence.protected(routes) }
    let before = try both()
    try RootRouteSliceIPv6Evidence.requireBaseline(before)
    let baseline = protected(before)
    let recorder = RouteSliceStatusRecorder()
    var tunnel: String?
    return .init(caseName: "network-apply-remove-ipv6",
        passReason: "ipv6-tunnel-route-applied-on-up-removed-on-disconnect-journal-v2-defaults-and-marked-rows-unchanged-both-families",
        splitIncludes: [prefix.rawValue],
        afterUp: { interface, root, pid, uid in
            tunnel = interface
            // Each status failure is reported with a bounded reason before the case fails.
            guard let status = recorder.report(for: interface, until: ContinuousClock.now.advanced(by: .seconds(30))) else {
                report("network-apply-remove-ipv6", "fail", "status-report-missing")
                throw RouteSliceCaseFailure.routesUnexpected
            }
            if let skip = status.skipped.first(where: { $0.prefix == prefix }) {
                report("network-apply-remove-ipv6", "fail", "ipv6-include-skipped-\(skip.reason.rawValue)")
                throw RouteSliceCaseFailure.routesUnexpected
            }
            guard status.skipped.isEmpty, status.skippedOverflow == 0,
                  status.installedRouteCount == 1, status.protectionRouteCount == 0 else {
                report("network-apply-remove-ipv6", "fail", "status-report-unexpected-counts")
                throw RouteSliceCaseFailure.routesUnexpected
            }
            try RootRouteSliceIPv6Evidence.requireTunnelRoute(interface)
            try RootRouteSliceEvidence.requireLiveEngine(root, interface: interface, pid: pid, uid: uid)
        },
        afterTeardown: { root in
            let after = try both()
            guard !after.contains(where: { $0.prefix == prefix }), RootRouteSliceEvidence.fixtureRows(after).isEmpty,
                  let tunnel, if_nametoindex(tunnel) == 0 else {
                throw RouteSliceCaseFailure.routesRemained
            }
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard protected(after) == baseline else { throw RouteSliceCaseFailure.foreignChanged }
        },
        observeReply: { try recorder.observe($0) },
        hostAddresses: RootRouteSliceIPv6Evidence.hostAddresses)
}

/// What the S7 crash case adds to the helper-kill case: the includes, the
/// pre-crash checks on the live tunnel, the route observation after the
/// driver is reaped and before recovery, and the checks right after startup
/// recovery (before the separate lease removal).
struct RootRouteSliceCrash {
    let caseName: String
    let splitIncludes: [String]
    let beforeKill: (_ interface: String, _ root: String, _ pid: Int32, _ uid: UInt32) throws -> Void
    let presentBeforeRecovery: () throws -> Bool
    let afterRecovery: (_ root: String) throws -> Void
    /// M3 D3c: as `RootRouteSliceJourney.fixtureDNS`, for the driver's helper
    /// and the recovering coordinator; the relay's replies feed the hook.
    var fixtureDNS = false
#if ZEOVPN_ROUTE_SLICE
    /// As `RootRouteSliceJourney.pilot`.
    var pilot: RootDNSPilot? = nil
#endif
    var observeReply: (@Sendable (Data) throws -> Void)? = nil
    /// The case's own fixed reason, in place of the route-presence one.
    var passReasonOverride: String? = nil
    /// Descriptive only: route presence is observed, never attributed. Rows
    /// present before recovery and absent afterwards do not show that the
    /// coordinator deleted them, so no removal is credited to it either way.
    func passReason(_ presentBeforeRecovery: Bool) -> String {
        if let passReasonOverride { return passReasonOverride }
        let reason = presentBeforeRecovery ? "startup-recovery-cleared-engine-journal-v2-routes-present-before-recovery-absent-afterward"
            : "startup-recovery-cleared-engine-journal-v2-routes-absent-before-recovery"
        return caseName.hasSuffix("-ipv6") ? "ipv6-" + reason : reason
    }
}

/// `network-crash-recovery`: the tunnel comes up with both includes and the
/// fixture holding it; before SIGKILL the two tunnel routes are verified on
/// the live owned utun and the v5 journal names the live runner. After the
/// driver is reaped, the case records whether any row for either fixture
/// prefix is still present, before a fresh coordinator with the production
/// route seams runs startup recovery. Right after startup recovery, before
/// the separate lease removal: no row for either prefix, engine-free v2
/// written on disk, no quarantine, and default routes and other marked rows
/// unchanged. Route presence is descriptive; no removal is attributed to the
/// coordinator. Live protection-route removal is outside this case. The
/// client identity file is required absent throughout: the helper unlinks it
/// at TLS connect, before the tunnel is up.
func rootRouteSliceCrashRecovery() throws -> RootRouteSliceCrash {
    let before = try RootRouteSliceEvidence.routes()
    guard RootRouteSliceEvidence.fixtureRows(before).isEmpty else { throw RouteSliceCaseFailure.baseline }
    let protected = RootRouteSliceEvidence.protected(before)
    return .init(caseName: "network-crash-recovery", splitIncludes: RootRouteSliceEvidence.includes,
        beforeKill: { interface, root, pid, uid in
            try RootRouteSliceEvidence.requireTunnelRoutes(interface)
            try RootRouteSliceEvidence.requireLiveEngine(root, interface: interface, pid: pid, uid: uid)
        },
        presentBeforeRecovery: {
            let present = !RootRouteSliceEvidence.fixtureRows(try RootRouteSliceEvidence.routes()).isEmpty
            report("route-presence-before-recovery", "measured", present ? "fixture-rows-present" : "fixture-rows-absent")
            return present
        },
        afterRecovery: { root in
            let after = try RootRouteSliceEvidence.routes()
            guard RootRouteSliceEvidence.fixtureRows(after).isEmpty else { throw RouteSliceCaseFailure.routesRemained }
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard RootRouteSliceEvidence.protected(after) == protected else { throw RouteSliceCaseFailure.foreignChanged }
        })
}

/// `network-crash-recovery-ipv6`: as `network-crash-recovery`, with only the
/// IPv6 include 2001:db8:1::/64 and the IPv6 tunnel assignment. Before
/// SIGKILL the utun carries both host addresses (only the kernel's IPv6
/// link-local address tolerated beside them), exactly one IPv6 row for the
/// prefix is the slice's tunnel route on it, no IPv4 fixture row exists, and
/// the v5 journal names the live runner. After the driver is reaped, whether
/// the IPv6 row survived the utun teardown is recorded, never attributed.
/// Right after startup recovery: no row for the prefix or the IPv4 fixture
/// prefixes, engine-free v2, no quarantine, and defaults and marked rows of
/// both families unchanged.
func rootRouteSliceCrashRecoveryIPv6() throws -> RootRouteSliceCrash {
    let prefix = RootRouteSliceIPv6Evidence.prefix
    let before = try RootRouteSliceIPv6Evidence.both()
    try RootRouteSliceIPv6Evidence.requireBaseline(before)
    let protected = RootRouteSliceIPv6Evidence.protected(before)
    return .init(caseName: "network-crash-recovery-ipv6", splitIncludes: [prefix.rawValue],
        beforeKill: { interface, root, pid, uid in
            try KernelInterfaceSnapshot.read(interface).requireHostAddresses(RootRouteSliceIPv6Evidence.hostAddresses, mtu: 1400)
            try RootRouteSliceIPv6Evidence.requireTunnelRoute(interface)
            try RootRouteSliceEvidence.requireLiveEngine(root, interface: interface, pid: pid, uid: uid)
        },
        presentBeforeRecovery: {
            let present = try RootRouteSliceIPv6Evidence.both().contains { $0.prefix == prefix }
            report("route-presence-before-recovery-ipv6", "measured", present ? "ipv6-row-present" : "ipv6-row-absent")
            return present
        },
        afterRecovery: { root in
            let after = try RootRouteSliceIPv6Evidence.both()
            guard !after.contains(where: { $0.prefix == prefix }), RootRouteSliceEvidence.fixtureRows(after).isEmpty else {
                throw RouteSliceCaseFailure.routesRemained
            }
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard RootRouteSliceIPv6Evidence.protected(after) == protected else { throw RouteSliceCaseFailure.foreignChanged }
        })
}

/// `network-lan-precedence`: an owned, paired feth LAN on 198.51.100.20/24
/// (verified eligible, with its connected row and route selection on the
/// recorded index) before the fixture pushes both includes. While up, the
/// journey's own engine.status report must show exactly one skip,
/// 198.51.100.0/24 as localNetwork, one installed route and no protection
/// route; the kernel shows no tunnel row for the LAN prefix and the slice
/// tunnel route for 203.0.113.0/24. After disconnect the LAN row and
/// selection are unchanged; after feth cleanup both interfaces are absent and
/// the original baseline (no fixture row, defaults and marked rows) holds.
func rootRouteSliceLANPrecedence(invoking: InvokingIdentity, journey: (RootRouteSliceJourney) throws -> Void) throws {
    let lan = IPPrefix(rawValue: "198.51.100.0/24")!, other = IPPrefix(rawValue: "203.0.113.0/24")!
    let probe = IPPrefix(rawValue: "198.51.100.30/32")!
    // Baseline 1, before the feth pair exists.
    let original = try RootRouteSliceEvidence.routes()
    guard RootRouteSliceEvidence.fixtureRows(original).isEmpty else { throw RouteSliceCaseFailure.baseline }
    let protected = RootRouteSliceEvidence.protected(original)
    let resources = try RootResources()
    let files = try RootLaneFiles(identity: invoking)
    func cleanup() throws {
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: { true }, sweep: { _ in true })
    }
    var owned: [(unit: UInt32, index: UInt32)] = []
    do {
        // One mutation at a time, each new interface recorded before the next.
        for _ in 0..<2 {
            guard let unit = (UInt32(4096)...UInt32(4223)).first(where: { u in
                if_nametoindex("feth\(u)") == 0 && !owned.contains(where: { $0.unit == u })
            }) else { throw RouteSliceCaseFailure.baseline }
            guard zeovpn_lane_feth_clone(unit, 1, 0) == 0 else { throw RouteSliceCaseFailure.unavailable }
            let index = if_nametoindex("feth\(unit)")
            guard index != 0 else { report("network-lan-precedence", "fail", "feth-index-unverified"); throw RouteSliceCaseFailure.unavailable }
            try resources.recordFeth(unit: unit, index: index)
            owned.append((unit, index))
        }
        let pid = zeovpn_lane_spawn_feth_peer(owned[0].unit, owned[0].index, owned[1].unit, owned[1].index)
        guard pid > 0 else { throw RouteSliceCaseFailure.unavailable }
        let peer = LaneChild(pid: pid)
        try resources.record(peer, uid: nil)
        let peerDeadline = ContinuousClock.now.advanced(by: .seconds(5))
        while try peer.poll() == nil && ContinuousClock.now < peerDeadline { Thread.sleep(forTimeInterval: 0.01) }
        let peered = try peer.stop(grace: .seconds(2))
        guard peered.exitStatus == 0, !peered.forced else { throw RouteSliceCaseFailure.unavailable }
        for feth in owned { guard zeovpn_lane_feth_up(feth.unit, feth.index) == 0 else { throw RouteSliceCaseFailure.unavailable } }
        guard zeovpn_lane_feth_address_id(owned[0].unit, owned[0].index, 1) == 0 else { throw RouteSliceCaseFailure.unavailable }
        let lanIndex = owned[0].index
        // Baseline 2, with the LAN up: on the named feth exactly the address and
        // mask, eligible by the planner's own rule, its one connected row on the
        // recorded index and the probe's selection there. The row and the
        // selection are saved and later compared by semantic identity.
        let lanName = "feth\(owned[0].unit)"
        func identity(_ route: KernelRoute) -> String {
            "\(route.prefix.rawValue) \(route.gateway) \(route.interfaceIndex) \(route.flags & ProtectionRouteMatcher.semanticFlags)"
        }
        func observeLAN() throws -> (row: String, selection: String) {
            guard if_nametoindex(lanName) == lanIndex else { throw RouteSliceCaseFailure.baseline }
            let records = (try? LocalNetworks.readRecords())?.filter { $0.name == lanName && $0.address.family == .ipv4 } ?? []
            guard records.count == 1, let record = records.first, record.address.rawValue == "198.51.100.20",
                  record.netmask == [255, 255, 255, 0], (try? LocalNetworks.subnets([record])) == [lan] else { throw RouteSliceCaseFailure.baseline }
            let rows = try RootRouteSliceEvidence.routes().filter { $0.prefix == lan && $0.interfaceIndex == lanIndex }
            guard rows.count == 1, let row = rows.first,
                  let selected = try? POSIXRouteTable().get(probe, scope: nil), selected.interfaceIndex == lanIndex else {
                throw RouteSliceCaseFailure.baseline
            }
            return (identity(row), identity(selected))
        }
        let settle = ContinuousClock.now.advanced(by: .seconds(5))
        while (try? observeLAN()) == nil && ContinuousClock.now < settle { Thread.sleep(forTimeInterval: 0.05) }
        let lanBaseline = try observeLAN()
        func requireLAN() throws {
            let now = try observeLAN()
            guard now.row == lanBaseline.row, now.selection == lanBaseline.selection else { throw RouteSliceCaseFailure.foreignChanged }
        }
        let recorder = RouteSliceStatusRecorder()
        try journey(.init(caseName: "network-lan-precedence", passReason: nil,
            splitIncludes: RootRouteSliceEvidence.includes,
            afterUp: { interface, root, pid, uid in
                guard let report = recorder.report(for: interface, until: ContinuousClock.now.advanced(by: .seconds(30))),
                      report.skipped == [.init(prefix: lan, reason: .localNetwork)], report.skippedOverflow == 0,
                      report.installedRouteCount == 1, report.protectionRouteCount == 0 else { throw RouteSliceCaseFailure.routesUnexpected }
                let index = if_nametoindex(interface)
                let rows = try RootRouteSliceEvidence.routes()
                guard index != 0, !rows.contains(where: { $0.prefix == lan && $0.interfaceIndex == index }),
                      rows.filter({ $0.prefix == other }).count == 1,
                      RootRouteSliceEvidence.tunnelRoute(other, index: index, in: rows) == .matching else { throw RouteSliceCaseFailure.routesUnexpected }
                try requireLAN()
                try RootRouteSliceEvidence.requireLiveEngine(root, interface: interface, pid: pid, uid: uid)
            },
            afterTeardown: { root in
                try requireLAN()
                guard !(try RootRouteSliceEvidence.routes()).contains(where: { $0.prefix == other }) else { throw RouteSliceCaseFailure.routesRemained }
                try RootRouteSliceEvidence.requireEngineFree(root)
            },
            observeReply: { try recorder.observe($0) }))
        try cleanup()
        // After feth cleanup: both interfaces gone and the original baseline back.
        guard owned.allSatisfy({ if_nametoindex("feth\($0.unit)") == 0 }) else { throw RouteSliceCaseFailure.routesRemained }
        let after = try RootRouteSliceEvidence.routes()
        guard RootRouteSliceEvidence.fixtureRows(after).isEmpty, RootRouteSliceEvidence.protected(after) == protected else {
            throw RouteSliceCaseFailure.foreignChanged
        }
        // Only after feth cleanup and the restored baseline.
        report("network-lan-precedence", "pass", "lan-include-skipped-localNetwork-by-status-report-other-include-installed-lan-row-and-selection-kept-feths-removed-baseline-restored")
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("network-lan-precedence-cleanup", "fail", "owned-feth-cleanup-incomplete"); throw error }
        throw failure
    }
}

/// The opt-in batches of the route-slice lane.
enum RouteSliceOptIn {
    case readiness(RouteSliceReadinessEntry.Selection)
#if ZEOVPN_ROUTE_SLICE
    case pilot(RouteSlicePilotBatch)
    /// PRD #53: whether a check's sockets stay in their VPN's tunnel.
    case boundCheck
    /// PRD #4 M4: the routes a profile leaves out.
    case leaveOut
    /// PRD #4 M5: a local network that takes a range of a connected VPN.
    case localRange
    /// PRD #4 M5: the Mac's way out moves to another router.
    case routerChange
    /// PRD #4 M6: a VPN whose gateway does not answer any more.
    case silentVPN
    /// PRD #4: names that start while the VPN is connected.
    case namesWhileConnected
    /// PRD #4: an approval that later connections use, until it is taken back.
    case namesApproved
#endif
}

/// The S7 cases run here, one at a time, each through the synthetic journey
/// with its own store and ownership ledger.
/// `selection` picks measurement 18's or the DNS pilot's opt-in cases
/// instead of the S7 set.
func runRouteSliceCases(invoking: InvokingIdentity, runner: URL, cancellation: LaneCancellation,
                        selection: RouteSliceOptIn? = nil, policy: RouteSliceQuiescence.Policy = .empty) throws {
    guard getuid() == 0, geteuid() == 0, laneRouteSliceBuild else { throw GuardFailure.rootRequired }
    let invocation = try RootLaneLock()
    defer { withExtendedLifetime(invocation) {} }
    try RootPreflight.check()
    var executable = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &executable, UInt32(executable.count)) > 0 else { throw GuardFailure.buildProductMissing }
    let source = String(decoding: executable.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    let fixture = URL(fileURLWithPath: source).deletingLastPathComponent().appendingPathComponent("ZeoVPNPrivilegedGatewayFixture").path
    let identity = try installDevelopmentRunnerIdentity(at: runner)
    let resources = try RootResources()
    var sweepEnvironment = EngineEnvironment.unavailable
    sweepEnvironment.directory = POSIXEngineIdentityDirectory()
    sweepEnvironment.processes = POSIXEngineProcesses()
    let sweeper = EngineSupervisor(environment: sweepEnvironment)
    let files = try RootLaneFiles(identity: invoking)
    func run(_ name: String, _ operation: () throws -> Void) throws {
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        do { try operation() }
        catch {
            // A case that graded itself already has its own record.
            if routeSliceCleanEnding(error) == nil {
                report(name, "fail", "route-slice-case-failed")
            }
            throw error
        }
        if cancellation.isRequested { throw RootRunFailure.interrupted }
    }
    func cleanup() throws {
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: { true }, sweep: { uid in sweeper.sweep(uid: uid, gid: uid) })
    }
    do {
#if ZEOVPN_ROUTE_SLICE
        if case .pilot(let batch)? = selection {
            func journey(_ name: String, _ routes: () throws -> RootRouteSliceJourney) throws {
                try run(name) {
                    try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                        runner: runner, identity: identity, cancellation: cancellation, routes: routes())
                }
            }
            switch batch {
            case .cases:
                try journey("dns-pilot-approval", rootRouteSlicePilotApproval)
                try journey("dns-pilot-route-loss", rootRouteSlicePilotRouteLoss)
                try journey("dns-pilot-revoke", rootRouteSlicePilotRevoke)
                try journey("dns-pilot-include-loss", rootRouteSlicePilotIncludeLoss)
                try run("dns-pilot-crash-recovery") {
                    try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: resources, cancellation: cancellation,
                        routes: rootRouteSlicePilotCrashRecovery())
                }
            case .storeRestart:
                try journey("dns-pilot-store-restart", rootRouteSlicePilotStoreRestart)
            case .sleep:
                try journey("dns-pilot-sleep") { try rootRouteSlicePilotSleep(cancellation: cancellation) }
            }
            try cleanup()
            report("route-slice-cases", "pass", batch.rawValue + "-cases-and-owned-resource-cleanup")
            return
        }
        if case .boundCheck? = selection {
            try run("network-bound-check") {
                // Another program's filter can take a connection over before
                // it reaches an interface.
                let before = RouteSliceQuiescence.check(policy)
                guard before != nil else {
                    report("network-bound-check", "inconclusive", "interception-blocked")
                    throw RouteSliceMultiFailure.inconclusive
                }
                try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                    identity: identity, cancellation: cancellation, members: RootRouteSliceMultiCases.twoProfiles) { lane in
                    try rootRouteSliceBoundCheck(lane, invoking: invoking, source: source, difference: {
                        RouteSliceQuiescence.difference(before: before, policy: policy)
                    })
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", "network-bound-check-and-owned-resource-cleanup")
            return
        }
        if case .leaveOut? = selection {
            try run("network-leave-out") {
                try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                    identity: identity, cancellation: cancellation, members: RootRouteSliceMultiCases.leaveOut) { lane in
                    try rootRouteSliceLeaveOut(lane, cancellation: cancellation)
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", "network-leave-out-and-owned-resource-cleanup")
            return
        }
        if case .localRange? = selection {
            try run("network-local-range") {
                try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                    identity: identity, cancellation: cancellation, members: RootRouteSliceMultiCases.localRange) { lane in
                    try rootRouteSliceLocalRange(lane, cancellation: cancellation)
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", "network-local-range-and-owned-resource-cleanup")
            return
        }
        if case .routerChange? = selection {
            try run("network-router-change") {
                try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                    identity: identity, cancellation: cancellation, members: RootRouteSliceMultiCases.protectionRepoint,
                    extraResolvers: [RootRouteSliceMultiEvidence.resolver]) { lane in
                    try rootRouteSliceRouterChange(lane, cancellation: cancellation)
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", "network-router-change-and-owned-resource-cleanup")
            return
        }
        if case .silentVPN? = selection {
            try run("network-silent-vpn") {
                try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                    identity: identity, cancellation: cancellation, members: RootRouteSliceMultiCases.silentVPN) { lane in
                    try rootRouteSliceSilentVPN(lane, cancellation: cancellation)
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", "network-silent-vpn-and-owned-resource-cleanup")
            return
        }
        if case .namesWhileConnected? = selection {
            let name = "names-while-connected"
            try run(name) {
                try rootRouteSliceNamesCase(name, owner: resources, cancellation: cancellation) { baseline in
                    try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                        runner: runner, identity: identity, cancellation: cancellation, routes: rootRouteSliceNamesWhileConnected(baseline))
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", name + "-and-owned-resource-cleanup")
            return
        }
        if case .namesApproved? = selection {
            let name = "names-approved"
            try run(name) {
                try rootRouteSliceNamesCase(name, owner: resources, cancellation: cancellation) { baseline in
                    try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                        identity: identity, cancellation: cancellation, members: RootRouteSliceMultiCases.namesApproved) { lane in
                        try rootRouteSliceNamesApproved(lane, baseline: baseline, cancellation: cancellation)
                    }
                    report(name, "pass", rootRouteSliceNamesApprovedReason)
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", name + "-and-owned-resource-cleanup")
            return
        }
        if case .readiness(let readiness)? = selection {
            try RouteSliceReadinessBatch.all(readiness.methods) { method in
                let name = readiness.kind.rawValue + "-" + method.rawValue
                try run(name) {
                    let readinessCase = readiness.kind == .readiness
                        ? try rootRouteSliceProductionReadiness(method: method, identity: invoking, policy: policy)
                        : try rootRouteSliceInvalidationDrift(method: method, identity: invoking, policy: policy)
                    try RouteSliceReadinessBatch.run(prepare: readinessCase.prepare, journey: {
                        try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                            runner: runner, identity: identity, cancellation: cancellation, routes: readinessCase.journey)
                    }, stop: readinessCase.stop, grade: readinessCase.grade, salvage: readinessCase.salvage,
                    cleanupFailed: { report(name, "fail", "lookup-cleanup-incomplete") })
                }
            }
            try cleanup()
            report("route-slice-cases", "pass", readiness.kind.rawValue + "-cases-and-owned-resource-cleanup")
            return
        }
#endif
        try run("network-apply-remove") {
            try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, cancellation: cancellation, routes: rootRouteSliceApplyRemove())
        }
        try run("network-apply-remove-ipv6") {
            try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, cancellation: cancellation, routes: rootRouteSliceApplyRemoveIPv6())
        }
        try run("network-crash-recovery") {
            try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: resources, cancellation: cancellation,
                routes: rootRouteSliceCrashRecovery())
        }
        try run("network-crash-recovery-ipv6") {
            try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: resources, cancellation: cancellation,
                routes: rootRouteSliceCrashRecoveryIPv6())
        }
        try run("network-lan-precedence") {
            try rootRouteSliceLANPrecedence(invoking: invoking) { routes in
                try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                    runner: runner, identity: identity, cancellation: cancellation, routes: routes)
            }
        }
        // PRD #4 M2: two profiles through one helper, then the re-point readback.
        func multi(_ members: [RootRouteSliceMember], resolvers: [IPAddressLiteral] = [],
                   _ body: (RootRouteSliceMulti) throws -> Void) throws {
            try rootRouteSliceMultiJourney(invoking: invoking, source: source, owner: resources, fixture: fixture, runner: runner,
                identity: identity, cancellation: cancellation, members: members, extraResolvers: resolvers, body: body)
        }
        try run("network-two-profiles") { try multi(RootRouteSliceMultiCases.twoProfiles, rootRouteSliceTwoProfiles) }
        try run("network-takeover") { try multi(RootRouteSliceMultiCases.takeover, rootRouteSliceTakeover) }
        try run("network-protection-routes") {
            try multi(RootRouteSliceMultiCases.protection, resolvers: [RootRouteSliceMultiEvidence.resolver], rootRouteSliceProtectionRoutes)
        }
        try run("network-repoint-readback") { try rootRouteSliceRepointReadback(invoking: invoking) }
        try run("network-protection-repoint") {
            try multi(RootRouteSliceMultiCases.protectionRepoint, resolvers: [RootRouteSliceMultiEvidence.resolver],
                      rootRouteSliceProtectionRepoint)
        }
#if ZEOVPN_ROUTE_SLICE
        // PRD #4 M3 D3c: scoped-DNS readback drift and crash recovery.
        try run("dns-readback-drift") {
            try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, cancellation: cancellation, routes: rootRouteSliceDNSReadbackDrift())
        }
        try run("dns-crash-recovery") {
            try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: resources, cancellation: cancellation,
                routes: rootRouteSliceDNSCrashRecovery())
        }
#endif
        try cleanup()
        report("route-slice-cases", "pass", "s7-m2-and-m3-dns-cases-and-owned-resource-cleanup")
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("route-slice-cleanup", "fail", "owned-resource-cleanup-incomplete"); throw error }
        throw failure
    }
}
#endif
