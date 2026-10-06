#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import ZeoVPNHelperLaunch
@testable import ZeoVPNHelperCore

enum RootSweepFailure: String, Error { case survivor, sweep, reuse, journalChanged, startup, range }

/// Kernel/process operations remain production implementations. The recorder
/// observes which identities the real startup recovery attempts to sweep.
final class RootSweepProcesses: EngineProcessControl, @unchecked Sendable {
    private let system = POSIXEngineProcesses()
    private let lock = NSLock()
    private var swept: Set<UInt32> = []
    private var listed: Set<UInt32> = []
    private var signalled: [Int32] = []
    private let refuseSweeper: Bool
    init(refuseSweeper: Bool = false) { self.refuseSweeper = refuseSweeper }
    var sweptIdentities: Set<UInt32> { lock.withLock { swept } }
    var listedIdentities: Set<UInt32> { lock.withLock { listed } }
    var fallbackSignals: [Int32] { lock.withLock { signalled } }
    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 { try system.launchTunnel(launch) }
    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32 {
        lock.withLock { _ = swept.insert(uid) }
        if refuseSweeper { throw LaneChildError.signalFailed }
        return try system.launchSweeper(uid: uid, gid: gid)
    }
    func pollExit(_ pid: Int32) -> ChildExit? { system.pollExit(pid) }
    func inspect(_ pid: Int32) -> InspectedProcess? { system.inspect(pid) }
    func processes(ownedBy uid: UInt32) throws -> [Int32] {
        lock.withLock { _ = listed.insert(uid) }
        return try system.processes(ownedBy: uid)
    }
    func killChild(_ pid: Int32) { system.killChild(pid) }
    func kill(_ pid: Int32) { lock.withLock { signalled.append(pid) }; system.kill(pid) }
}

func rootFallbackSweepCase(
    files: RootLaneFiles, resources: RootResources, source: String, invokingUID: UInt32
) throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let uid = UInt32(EngineIdentityRange.first)
    let (survivor, descriptor) = try startOwnedProbe(uid: uid, survivor: true, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    try waitForFixedProgress(descriptor: descriptor, code: "survivor-ready", lifetime: .seconds(15))
    try verifyReservedChild(survivor, uid: uid)
    let reaper = RootProbeReaper(child: survivor)
    let processes = RootSweepProcesses(refuseSweeper: true)
    let supervisor = EngineSupervisor(environment: sweepEnvironment(processes))
    var swept = supervisor.sweep(uid: uid, gid: uid)
    try reaper.finish()
    if !swept, try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty { swept = supervisor.sweep(uid: uid, gid: uid) }
    guard swept, processes.fallbackSignals == [survivor.pid],
          try survivor.poll()?.signal == SIGKILL,
          try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty else { throw RootSweepFailure.sweep }
    resources.release(descriptor: descriptor)
    report("helper-fallback-seam", "explained", "injected-sweeper-refusal-only")
    report("helper-fallback-kill", "pass", "real-posix-identity-check-signal-and-parent-reap")
}

/// Reap the planted child as its real parent would after SIGCHLD, so a zombie
/// owned by the test does not make the production process-list check fail.
final class RootProbeReaper: @unchecked Sendable {
    private let lock = NSLock()
    private var stopped = false
    private let finished = DispatchSemaphore(value: 0)
    init(child: LaneChild) {
        Thread { [self] in
            defer { finished.signal() }
            let deadline = ContinuousClock.now.advanced(by: .seconds(150))
            while !lock.withLock({ stopped }) && ContinuousClock.now < deadline {
                do { if try child.poll() != nil { return } }
                catch { return }
                Thread.sleep(forTimeInterval: 0.005)
            }
        }.start()
    }
    func finish() throws {
        guard finished.wait(timeout: .now() + 5) == .success else {
            lock.withLock { stopped = true }
            throw RootSweepFailure.survivor
        }
    }
}

private func sweepEnvironment(_ processes: RootSweepProcesses) -> EngineEnvironment {
    var environment = EngineEnvironment.unavailable
    environment.directory = POSIXEngineIdentityDirectory()
    environment.processes = processes
    return environment
}

func rootSurvivorSweepCase(
    files: RootLaneFiles, resources: RootResources, source: String, invokingUID: UInt32
) throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let uid = UInt32(EngineIdentityRange.first)
    let (survivor, descriptor) = try startOwnedProbe(uid: uid, survivor: true, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    try waitForFixedProgress(descriptor: descriptor, code: "survivor-ready", lifetime: .seconds(15))
    try verifyReservedChild(survivor, uid: uid)

    // A second production drop targets this occupied UID with NPROC=1.
    // Record whether it reaches exec or the shim refuses; neither is invented.
    let (second, secondFD) = try startOwnedProbe(uid: uid, survivor: true, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    var secondReachedExec = false
    do {
        try waitForFixedProgress(descriptor: secondFD, code: "survivor-ready", lifetime: .seconds(15))
        try verifyReservedChild(second, uid: uid)
        secondReachedExec = true
    } catch {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        var outcome: LaneChildOutcome?
        while ContinuousClock.now < deadline {
            outcome = try second.poll()
            if outcome != nil { break }
            Thread.sleep(forTimeInterval: 0.01)
        }
        guard let status = outcome?.exitStatus, status == Int32(ZEOVPN_CHILD_STATUS_USER_ID) else { throw error }
        report("setuid-with-survivor", "pass", "production-setuid-step-refused")
    }
    if secondReachedExec { report("setuid-with-survivor", "pass", "production-drop-reached-exec-with-survivor") }

    let firstReaper = RootProbeReaper(child: survivor)
    let secondReaper = RootProbeReaper(child: second)
    let processes = RootSweepProcesses()
    let supervisor = EngineSupervisor(environment: sweepEnvironment(processes))
    var swept = supervisor.sweep(uid: uid, gid: uid)
    try firstReaper.finish()
    try secondReaper.finish()
    if !swept, try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty {
        // A parent-owned zombie can outlive the first process-list sample.
        // Require another real sweep to succeed before allowing UID reuse.
        swept = supervisor.sweep(uid: uid, gid: uid)
        report("survivor-parent-reap", "pass", "sweep-rechecked-after-parent-reap")
    }
    guard swept, try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty,
          try survivor.poll()?.signal == SIGKILL else { throw RootSweepFailure.sweep }
    resources.release(descriptor: descriptor)
    resources.release(descriptor: secondFD)

    let (reused, reusedFD) = try startOwnedProbe(uid: uid, survivor: true, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    try waitForFixedProgress(descriptor: reusedFD, code: "survivor-ready", lifetime: .seconds(15))
    try verifyReservedChild(reused, uid: uid)
    try LaneMessage(kind: .stop).write(to: reusedFD)
    guard shutdown(reusedFD, SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while try reused.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
    guard try reused.poll()?.exitStatus == 0 else { throw RootSweepFailure.reuse }
    resources.release(descriptor: reusedFD)
    report("survivor-sweep-reuse", "pass", "alive-before-sweep-gone-before-uid-reuse")
}

func rootDegradedSweepCase(
    unverifiable: Bool, files: RootLaneFiles, resources: RootResources, source: String, invokingUID: UInt32
) throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    // Every coordinator can run a startup range sweep. This case permits only
    // its ledger-owned survivor in the immediately preceding inventory.
    try RootPreflight.check()
    let uid = UInt32(EngineIdentityRange.first)
    let (survivor, descriptor) = try startOwnedProbe(uid: uid, survivor: true, files: files,
        resources: resources, source: source, invokingUID: invokingUID)
    try waitForFixedProgress(descriptor: descriptor, code: "survivor-ready", lifetime: .seconds(15))
    try verifyReservedChild(survivor, uid: uid)
    let root = files.path + (unverifiable ? "/degraded-unverifiable" : "/degraded-corrupt")
    guard mkdir(root, unverifiable ? 0o755 : 0o700) == 0,
          mkdir(root + "/leases", 0o700) == 0,
          mkdir(root + "/leases/00000000-0000-4000-8000-000000000009", 0o700) == 0 else { throw LaneFileFailure.open }
    let journal = URL(fileURLWithPath: root + "/journal.json")
    let marker = URL(fileURLWithPath: root + "/leases/00000000-0000-4000-8000-000000000009/client.p12")
    let corrupt = Data("{invalid-journal".utf8)
    let untouched = Data("per-record-removal-control".utf8)
    try corrupt.write(to: journal)
    try untouched.write(to: marker)
    let reaper = RootProbeReaper(child: survivor)
    let processes = RootSweepProcesses()
    try RootPreflight.check(ownedSurvivors: [try resources.preflightSurvivor(survivor, uid: uid)])
    let coordinator = LeaseCoordinator(root: root, expectedOwnerUID: 0, random: SystemCapabilityRandomSource(),
        fileSystem: POSIXLeaseFileSystem(), engineEnvironment: sweepEnvironment(processes))
    try reaper.finish()
    // The startup sweep lists every reserved identity and launches a sweeper
    // only where processes remain (EngineSupervisor.sweepReservedRange);
    // preflight proved the rest of the range empty.
    let caseID = unverifiable ? "degraded-unverifiable-store" : "degraded-corrupt-journal"
    let health = coordinator.currentHealth()
    for (holds, condition) in [
        (health.mode == .quiescing, "mode-not-quiescing"),
        (health.activeLeaseCount == (unverifiable ? 0 : 1), "unexpected-lease-count"),
        (processes.listedIdentities == Set(EngineIdentityRange.all.map(UInt32.init)), "range-not-fully-listed"),
        (processes.sweptIdentities == [uid], "sweeper-not-only-survivor-identity"),
        (try survivor.poll()?.signal == SIGKILL, "survivor-not-killed"),
        (try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty, "survivor-identity-not-empty"),
    ] where !holds {
        report(caseID, "fail", condition)
        throw RootSweepFailure.startup
    }
    guard try Data(contentsOf: journal) == corrupt, try Data(contentsOf: marker) == untouched else { throw RootSweepFailure.journalChanged }
    resources.release(descriptor: descriptor)
    report(caseID, "pass", "full-range-listed-survivor-swept-record-files-unchanged")
}
#endif
