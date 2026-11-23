#if DEBUG
import Darwin
import Foundation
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
    /// live agents, the survivor) and the desktop self-test stay available;
    /// none of them is a case on its own.
    static let normalOnly: Set<LaneRole> = [
        .rootCases, .live, .liveTemplate, .publicPin, .routeStability, .isolationProbe,
        .networkSpike, .networkSpikePlan, .networkSpikePromptControl, .networkSpikeProgressControl,
        .networkSpikeVerify, .networkSpikeCleanup, .networkSpikeWorker, .networkSpikeClient,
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
        for role in [LaneRole.helperKillDriver, .authAgent, .liveAgent, .selfTest, .survivor] {
            guard allowed(role, routeSliceBuild: true), allowed(role, routeSliceBuild: false) else { throw GuardFailure.executableUnsafe }
        }
        // This binary's own mode decides the entry gate.
        guard allowed(.routeSliceCases, routeSliceBuild: laneRouteSliceBuild) == laneRouteSliceBuild else { throw GuardFailure.executableUnsafe }
        try journalControls()
    }

    /// The written schema version is read from the bytes, not the decoded
    /// snapshot: an engine-free journal from the production encoder reads as
    /// written v2 in either build, though a route-slice build decodes it as v3.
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

/// What one S7 case adds to the synthetic journey: the split includes the
/// fixture pushes, and checks once the tunnel is up (with the live runner's
/// pid and UID) and after teardown. Each check gets the lane files root.
struct RootRouteSliceJourney {
    let caseName: String
    let passReason: String
    let splitIncludes: [String]
    let afterUp: (_ interface: String, _ root: String, _ pid: Int32, _ uid: UInt32) throws -> Void
    let afterTeardown: (_ root: String) throws -> Void
}

enum RouteSliceCaseFailure: String, Error {
    case baseline, routesMissing, routesUnexpected, routesRemained, journal, foreignChanged, unavailable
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
    /// While up: schema v3 with exactly one lease, whose engine names this
    /// runner (pid and UID) and this utun's unit.
    static func requireLiveEngine(_ root: String, interface: String, pid: Int32, uid: UInt32) throws {
        let (written, snapshot) = try journal(root)
        let engines = snapshot.leases.compactMap(\.engine)
        guard written == 3, snapshot.leases.count == 1, engines.count == 1, let engine = engines.first,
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
/// the v3 journal names this lease's engine with the live runner and utun.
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
    /// Descriptive only: route presence is observed, never attributed. Rows
    /// present before recovery and absent afterwards do not show that the
    /// coordinator deleted them, so no removal is credited to it either way.
    func passReason(_ presentBeforeRecovery: Bool) -> String {
        presentBeforeRecovery ? "startup-recovery-cleared-engine-journal-v2-routes-present-before-recovery-absent-afterward"
            : "startup-recovery-cleared-engine-journal-v2-routes-absent-before-recovery"
    }
}

/// `network-crash-recovery`: the tunnel comes up with both includes and the
/// fixture holding it; before SIGKILL the two tunnel routes are verified on
/// the live owned utun and the v3 journal names the live runner. After the
/// driver is reaped, the case records whether any row for either fixture
/// prefix is still present, before a fresh coordinator with the production
/// route seams runs startup recovery. Right after startup recovery, before
/// the separate lease removal: no row for either prefix, engine-free v2
/// written on disk, no quarantine, and default routes and other marked rows
/// unchanged. Route presence is descriptive; no removal is attributed to the
/// coordinator. Live protection-route removal is outside this case.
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

/// The S7 cases run here, one at a time, each through the synthetic journey
/// with its own store and ownership ledger.
func runRouteSliceCases(invoking: InvokingIdentity, runner: URL, cancellation: LaneCancellation) throws {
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
        catch { report(name, "fail", "route-slice-case-failed"); throw error }
        if cancellation.isRequested { throw RootRunFailure.interrupted }
    }
    func cleanup() throws {
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: { true }, sweep: { uid in sweeper.sweep(uid: uid, gid: uid) })
    }
    do {
        try run("network-apply-remove") {
            try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, cancellation: cancellation, routes: rootRouteSliceApplyRemove())
        }
        try run("network-crash-recovery") {
            try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: resources, cancellation: cancellation,
                routes: rootRouteSliceCrashRecovery())
        }
        try cleanup()
        report("route-slice-cases", "pass", "s7-cases-and-owned-resource-cleanup")
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("route-slice-cleanup", "fail", "owned-resource-cleanup-incomplete"); throw error }
        throw failure
    }
}
#endif
