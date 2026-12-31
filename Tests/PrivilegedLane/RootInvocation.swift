#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

enum RootRunFailure: String, Error { case interrupted }

/// The clean-up after the ordinary cases, passed or not: complete only when
/// the look at the whole table finds no route of ours either.
func cleanUpRootCases(history: RootCleanupHistory, cleanUp: () throws -> Void, requireNoRoutes: () throws -> Void) throws {
    try history.attempt {
        try cleanUp()
        try requireNoRoutes()
    }
}

func rootCasesCleanUpControls() throws {
    let before: Set<String> = ["default 198.19.10.1 UGScg en0"]
    let foreign = "198.19.128/17 198.19.128.1 UGSc utun9", helperRoute = "198.19.10.9 198.19.10.1 UGHS en0"
    for (row, isOurs) in [(foreign, false), (helperRoute, true)] {
        let history = RootCleanupHistory()
        var changes = 0, passed = false
        // As after cases that all passed: the pass is reported only behind it.
        do {
            try cleanUpRootCases(history: history, cleanUp: {}) {
                try LaneRoutes.requireNoneOfOurs(before: before, after: before.union([row])) { _ in changes += 1 }
            }
            passed = true
        } catch InterfaceCaseFailure.remained {}
        // Gone at a second look: that does not make up for the first one.
        try cleanUpRootCases(history: history, cleanUp: {}) {
            try LaneRoutes.requireNoneOfOurs(before: before, after: before) { _ in changes += 1 }
        }
        let record = history.cleanRecord(caseFailed: true, interrupted: false, failure: InterfaceCaseFailure.routeChanged)
        guard changes == 1, passed == !isOurs, (record == nil) == isOurs else { throw GuardFailure.executableUnsafe }
    }
}

func runRootCases(invoking: InvokingIdentity, runner: URL, cancellation: LaneCancellation) async throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let invocation = try RootLaneLock()
    defer { withExtendedLifetime(invocation) {} }
    try RootPreflight.check()
    var executable = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &executable, UInt32(executable.count)) > 0 else { throw GuardFailure.buildProductMissing }
    let source = String(decoding: executable.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    let fixture = URL(fileURLWithPath: source).deletingLastPathComponent().appendingPathComponent("ZeoVPNPrivilegedGatewayFixture").path
    let identity = try installDevelopmentRunnerIdentity(at: runner)
    let routesBefore = try LaneRoutes.capture(interface: nil)
    let files = try RootLaneFiles(identity: invoking)
    let resources = try RootResources()
    var sweepEnvironment = EngineEnvironment.unavailable
    sweepEnvironment.directory = POSIXEngineIdentityDirectory()
    sweepEnvironment.processes = POSIXEngineProcesses()
    let sweeper = EngineSupervisor(environment: sweepEnvironment)

    var caseFailed = false

    func checkInterruption() throws {
        if cancellation.isRequested { throw RootRunFailure.interrupted }
    }
    func run(_ name: String, _ operation: () throws -> Void) throws {
        try checkInterruption()
        do { try operation() }
        catch { caseFailed = true; report(name, "fail", "root-case-failed"); throw error }
        try checkInterruption()
    }
    func cleanup() throws {
        try cleanUpRootCases(history: resources.history) {
            try resources.cleanUp(files: files, stopEngines: {}, enginesGone: { true }, sweep: { uid in sweeper.sweep(uid: uid, gid: uid) })
        } requireNoRoutes: {
            // Another program's change is named by its own line.
            try LaneRoutes.requireNoneOfOurs(site: "root-cases-whole-table", before: routesBefore)
        }
    }
    do {
        try files.copyProbe(from: source, invokingUID: invoking.uid)
        try run("interface-and-host-routes") { try rootInterfaceCases(owner: resources) }
        try run("production-drop-probe") {
            try rootIsolationCase(files: files, resources: resources, source: source, invokingUID: invoking.uid)
        }
        try run("survivor-sweep-reuse") {
            try rootSurvivorSweepCase(files: files, resources: resources, source: source, invokingUID: invoking.uid)
        }
        for unverifiable in [false, true] {
            try run(unverifiable ? "degraded-unverifiable-store" : "degraded-corrupt-journal") {
                try rootDegradedSweepCase(unverifiable: unverifiable, files: files, resources: resources, source: source, invokingUID: invoking.uid)
            }
        }
        try run("helper-fallback-kill") {
            try rootFallbackSweepCase(files: files, resources: resources, source: source, invokingUID: invoking.uid)
        }
        try run("natural-route-probe") { try rootRouteCase(resources: resources, fixture: fixture, invoking: invoking) }
        try run("synthetic-password") {
            try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, cancellation: cancellation)
        }
        try run("engine-certificate-reconnect") {
            try rootSyntheticJourney(certificate: true, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, certificateMode: .reconnect, cancellation: cancellation)
        }
        try run("engine-certificate-wrong-passphrase") {
            try rootSyntheticJourney(certificate: true, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, certificateMode: .wrongPassphrase, cancellation: cancellation)
        }
        try run("runner-sigkill-detach") {
            try rootSyntheticJourney(certificate: false, invoking: invoking, source: source, owner: resources, fixture: fixture,
                runner: runner, identity: identity, killTunnel: true, cancellation: cancellation)
        }
        try run("helper-kill-and-restart") {
            try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: resources, cancellation: cancellation)
        }
        try cleanup()
        try run("scoped-route-table-after-the-cases") { try resources.verifyRoutesRestored() }
        report("root-cases", "pass", "prepared-local-cases-and-owned-resource-cleanup")
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("root-cleanup", "fail", "owned-resource-cleanup-incomplete"); throw error }
        // The cause follows as the entry record, with the exit status it always had.
        if let record = resources.history.cleanRecord(caseFailed: caseFailed, interrupted: cancellation.isRequested, failure: failure) {
            report("root-cases", "fail", record)
        }
        throw failure
    }
}
#endif
