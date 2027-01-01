#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

enum RootResourceFailure: String, Error {
    case unownedIdentity, foreignReservedProcess, engineRemains, sweepFailed, interfaceRemains, forcedChild, childReapFailed, cleanupInProgress
}

/// One root invocation's ownership ledger. Only explicitly claimed identities
/// may be swept on interruption. The degraded-start case separately authorizes
/// the production range sweep after the full preflight.
final class RootResources: @unchecked Sendable {
    private let lock = NSLock()
    private var identities: Set<UInt32> = []
    private var children: [pid_t: LaneChild] = [:]
    private var enginePIDs: Set<pid_t> = []
    private var interfaces: [any TunnelInterface] = []
    /// Fake-ethernet interfaces this invocation created, by unit and the
    /// index read right after creation.
    private var feths: [(unit: UInt32, index: UInt32)] = []
    private var routes: [RootScopedRoute] = []
    private var heldRows: [LaneHeldRows] = []
    private var descriptors: Set<Int32> = []
    private var journeyCleanups: [() throws -> Void] = []
    /// Every clean-up attempt of this invocation, its journeys' included.
    let history = RootCleanupHistory()
    private var cleaned = false
    private var cleaning = false

    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    }

    func claim(_ uid: UInt32) throws {
        guard lock.withLock({ !cleaned && !cleaning }) else { throw RootResourceFailure.unownedIdentity }
        guard EngineIdentityRange.all.contains(Int(uid)), POSIXEngineIdentityDirectory().lookup(uid) == .noRecord else {
            throw RootResourceFailure.unownedIdentity
        }
        let system = POSIXEngineProcesses()
        let current = try system.processes(ownedBy: uid)
        let recorded = lock.withLock { (Array(children.values), enginePIDs) }
        var owned = recorded.1
        for child in recorded.0 where try child.poll() == nil { owned.insert(child.pid) }
        guard current.allSatisfy({ owned.contains($0) }) else { throw RootResourceFailure.foreignReservedProcess }
        try lock.withLock {
            guard !cleaned && !cleaning else { throw RootResourceFailure.unownedIdentity }
            _ = identities.insert(uid)
        }
    }

    func record(_ child: LaneChild, uid: UInt32?) throws {
        try lock.withLock {
            guard !cleaned, uid == nil || identities.contains(uid!) else { throw RootResourceFailure.unownedIdentity }
            children[child.pid] = child
        }
    }

    func recordEngine(pid: pid_t, uid: UInt32) throws {
        try lock.withLock {
            guard !cleaned, pid > 0, identities.contains(uid) else { throw RootResourceFailure.unownedIdentity }
            enginePIDs.insert(pid)
        }
    }

    func engineReaped(pid: pid_t) { lock.withLock { _ = enginePIDs.remove(pid) } }

    /// Adopt only the attested engine of this still-owned helper child. The
    /// parent observes this engine's departure; it does not own waitpid.
    func adoptDriverEngine(_ driver: LaneChild, snapshot: RootDriverSnapshot) throws {
        guard lock.withLock({ children[driver.pid] === driver && !cleaned && !cleaning }),
              try driver.poll() == nil, POSIXEngineIdentityDirectory().lookup(snapshot.u) == .noRecord,
              let process = POSIXEngineProcesses().inspect(snapshot.p), process.identity == snapshot.identity,
              process.realUID == snapshot.u, process.effectiveUID == snapshot.u,
              try Set(POSIXEngineProcesses().processes(ownedBy: snapshot.u)) == [snapshot.p] else {
            throw RootResourceFailure.foreignReservedProcess
        }
        lock.withLock { identities.insert(snapshot.u); enginePIDs.insert(snapshot.p) }
    }

    func preflightSurvivor(_ child: LaneChild, uid: UInt32) throws -> OwnedReservedProcess {
        guard lock.withLock({ children[child.pid] === child && identities.contains(uid) }),
              try child.poll() == nil, let inspected = POSIXEngineProcesses().inspect(child.pid),
              inspected.realUID == uid, inspected.effectiveUID == uid else { throw RootResourceFailure.unownedIdentity }
        return OwnedReservedProcess(uid: uid, identity: inspected.identity)
    }

    var interfaceNames: [String] { lock.withLock { interfaces.map { $0.name.rawValue } } }

    func configureNetworkSpikeInterface(_ snapshot: RootDriverSnapshot) throws {
        guard let interface = lock.withLock({ interfaces.first { $0.name.rawValue == snapshot.interface } }),
              if_nametoindex(snapshot.interface) != 0 else { throw RootResourceFailure.interfaceRemains }
        try interface.applyHostAddresses(ipv4: .init(rawValue: "192.0.2.10"), ipv6: .init(rawValue: "2001:db8::10"), mtu: 1500)
    }

    func record(_ interface: any TunnelInterface) {
        lock.withLock { precondition(!cleaned); interfaces.append(interface) }
    }

    /// Record an owned feth before any further mutation. Refused after cleanup.
    func recordFeth(unit: UInt32, index: UInt32) throws {
        try lock.withLock {
            guard !cleaned, !cleaning, (4096...4223).contains(unit), index != 0,
                  !feths.contains(where: { $0.unit == unit }) else { throw RootResourceFailure.unownedIdentity }
            feths.append((unit, index))
        }
    }

    func record(_ route: RootScopedRoute) {
        lock.withLock { precondition(!cleaned); routes.append(route) }
    }

    /// Before anything can be put on the list.
    func record(_ rows: LaneHeldRows) {
        lock.withLock { precondition(!cleaned && !cleaning); heldRows.append(rows) }
    }

    func record(descriptor: Int32) {
        lock.withLock { precondition(!cleaned && descriptor >= 0); descriptors.insert(descriptor) }
    }

    func release(descriptor: Int32) {
        lock.withLock {
            if descriptors.remove(descriptor) != nil { Darwin.close(descriptor) }
        }
    }

    func retainJourneyCleanup(_ cleanup: @escaping () throws -> Void) {
        lock.withLock { precondition(!cleaned && !cleaning); journeyCleanups.append(cleanup) }
    }

    /// After the clean-up of a run whose cases all passed.
    func verifyRoutesRestored() throws {
        for route in lock.withLock({ routes }) { try route.verifyRestored() }
    }

    /// The parent keeps the RPC reader alive during cooperative agent stop.
    /// Engine children belong to the supervisor and are never waitpid'd here;
    /// its bounded teardown verifier must finish before identities/files go.
    /// `priorFailure` (an unverified activation withdrawal, M3 D3c) still
    /// lets every process, engine, route and interface step run, but keeps
    /// the run's files for review and is the error thrown.
    func cleanUp(
        files: RootLaneFiles,
        priorFailure: (any Error)? = nil,
        stopEngines: () -> Void,
        enginesGone: () -> Bool,
        sweep: (UInt32) -> Bool
    ) throws {
        let needed = try lock.withLock {
            if cleaned { return false }
            guard !cleaning else { throw RootResourceFailure.cleanupInProgress }
            cleaning = true
            return true
        }
        if !needed { return }
        defer { lock.withLock { cleaning = false } }
        var firstFailure: Error? = priorFailure
        func attempt(_ operation: () throws -> Void) {
            do { try operation() }
            catch { if firstFailure == nil { firstFailure = error } }
        }
        let journeys = lock.withLock { journeyCleanups }
        for cleanup in journeys { attempt(cleanup) }
        stopEngines()
        let ownedChildren = lock.withLock { Array(children.values) }
        var forced = false
        var childFailed = false
        for child in ownedChildren {
            do {
                let outcome = try child.stop(grace: .seconds(20))
                forced = forced || outcome.forced
            } catch { childFailed = true }
        }
        if childFailed { firstFailure = firstFailure ?? RootResourceFailure.childReapFailed }
        let engineDeadline = ContinuousClock.now.advanced(by: .seconds(15))
        while !enginesGone() && ContinuousClock.now < engineDeadline { Thread.sleep(forTimeInterval: 0.01) }
        let engineExitVerified = enginesGone()
        if !engineExitVerified { firstFailure = firstFailure ?? RootResourceFailure.engineRemains }
        let ownedIdentities = lock.withLock { identities.sorted() }
        for uid in ownedIdentities where !childFailed && engineExitVerified {
            attempt {
            let recorded = lock.withLock { (Array(children.values), enginePIDs) }
            var owned = recorded.1
            for child in recorded.0 where try child.poll() == nil { owned.insert(child.pid) }
            guard try POSIXEngineProcesses().processes(ownedBy: uid).allSatisfy({ owned.contains($0) }) else {
                throw RootResourceFailure.foreignReservedProcess
            }
            guard sweep(uid), try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty else { throw RootResourceFailure.sweepFailed }
            }
        }
        let opened = lock.withLock { interfaces }
        let ownedRoutes = lock.withLock { routes }
        for route in ownedRoutes { attempt { try route.remove() } }
        // No helper writes any more, and their interfaces still stand.
        let held = lock.withLock { heldRows }
        for rows in held { attempt { try rows.removeStanding() } }
        for interface in opened { interface.removeHostAddresses(); interface.close() }
        let interfaceDeadline = ContinuousClock.now.advanced(by: .seconds(5))
        while opened.contains(where: { if_nametoindex($0.name.rawValue) != 0 }) && ContinuousClock.now < interfaceDeadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        if !opened.allSatisfy({ if_nametoindex($0.name.rawValue) == 0 }) {
            firstFailure = firstFailure ?? RootResourceFailure.interfaceRemains
        }
        // Owned feths: destroy only the recorded identity; a different current
        // identity is preserved and reported; absence is verified after delete.
        for feth in lock.withLock({ feths }) {
            let name = "feth\(feth.unit)"
            let current = if_nametoindex(name)
            if current == 0 { continue }
            guard current == feth.index else {
                report("cleanup", "fail", "feth-identity-changed-preserved")
                firstFailure = firstFailure ?? RootResourceFailure.interfaceRemains
                continue
            }
            _ = zeovpn_lane_feth_clone(feth.unit, 0, feth.index)
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while if_nametoindex(name) != 0 && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            if if_nametoindex(name) != 0 { firstFailure = firstFailure ?? RootResourceFailure.interfaceRemains }
        }
        for route in ownedRoutes { attempt { try route.verifyRemoved() } }
        for rows in held { attempt { try rows.requireGone(within: .seconds(5)) } }
        lock.withLock {
            descriptors.forEach { Darwin.close($0) }
            descriptors.removeAll()
        }
        // Retain files and delegated ledgers when process/route teardown is
        // incomplete, so the outer owner can retry. Always close interfaces.
        if firstFailure == nil {
            attempt { try files.cleanUp() }
            if firstFailure == nil { lock.withLock { cleaned = true; journeyCleanups.removeAll() } }
        }
        if forced {
            report("cleanup", "fail", "owned-child-forced-kill")
            firstFailure = firstFailure ?? RootResourceFailure.forcedChild
        }
        if let firstFailure { throw firstFailure }
    }
}
#endif
