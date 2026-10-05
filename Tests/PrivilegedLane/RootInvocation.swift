#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

enum RootRunFailure: Error { case interrupted }

func runRootCases(invoking: InvokingIdentity, runner: URL) async throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let cancellation = LaneCancellation()
    let handledSignals = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
    let previous = handledSignals.map { signal($0, zeovpn_lane_signal_noop) }
    let sources = handledSignals.map { number in
        let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
        source.setEventHandler { cancellation.request() }
        return source
    }
    defer {
        sources.forEach { $0.cancel() }
        for (number, handler) in zip(handledSignals, previous) { signal(number, handler) }
    }
    for source in sources {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            source.setRegistrationHandler { continuation.resume() }
            source.resume()
        }
    }
    let invocation = try RootLaneLock()
    defer { withExtendedLifetime(invocation) {} }
    try RootPreflight.check()
    var executable = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &executable, UInt32(executable.count)) > 0 else { throw GuardFailure.buildProductMissing }
    let source = String(decoding: executable.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    let fixture = URL(fileURLWithPath: source).deletingLastPathComponent().appendingPathComponent("ZeoVPNPrivilegedGatewayFixture").path
    let identity = try installDevelopmentRunnerIdentity(at: runner)
    let files = try RootLaneFiles(identity: invoking)
    let resources = try RootResources()
    var sweepEnvironment = EngineEnvironment.unavailable
    sweepEnvironment.directory = POSIXEngineIdentityDirectory()
    sweepEnvironment.processes = POSIXEngineProcesses()
    let sweeper = EngineSupervisor(environment: sweepEnvironment)

    func checkInterruption() throws {
        if cancellation.isRequested { throw RootRunFailure.interrupted }
    }
    func run(_ name: String, _ operation: () throws -> Void) throws {
        try checkInterruption()
        do { try operation() }
        catch { report(name, "fail", "root-case-failed"); throw error }
        try checkInterruption()
    }
    func cleanup() throws {
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: { true }, sweep: { uid in sweeper.sweep(uid: uid, gid: uid) })
    }
    do {
        try files.copyProbe(from: source, invokingUID: invoking.uid)
        try run("interface-and-host-routes") { try rootInterfaceCases() }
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
        try cleanup()
        report("root-cases", "pass", "prepared-local-cases-and-owned-resource-cleanup")
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("root-cleanup", "fail", "owned-resource-cleanup-incomplete"); throw error }
        throw failure
    }
}
#endif
