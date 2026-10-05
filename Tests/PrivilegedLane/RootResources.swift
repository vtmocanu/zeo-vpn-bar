#if DEBUG
import Darwin
import Foundation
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
    private var routes: [RootScopedRoute] = []
    private var descriptors: Set<Int32> = []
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

    var interfaceNames: [String] { lock.withLock { interfaces.map { $0.name.rawValue } } }

    func record(_ interface: any TunnelInterface) {
        lock.withLock { precondition(!cleaned); interfaces.append(interface) }
    }

    func record(_ route: RootScopedRoute) {
        lock.withLock { precondition(!cleaned); routes.append(route) }
    }

    func record(descriptor: Int32) {
        lock.withLock { precondition(!cleaned && descriptor >= 0); descriptors.insert(descriptor) }
    }

    func release(descriptor: Int32) {
        lock.withLock {
            if descriptors.remove(descriptor) != nil { Darwin.close(descriptor) }
        }
    }

    /// The parent keeps the RPC reader alive during cooperative agent stop.
    /// Engine children belong to the supervisor and are never waitpid'd here;
    /// its bounded teardown verifier must finish before identities/files go.
    func cleanUp(
        files: RootLaneFiles,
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
        guard !childFailed else { throw RootResourceFailure.childReapFailed }
        let engineDeadline = ContinuousClock.now.advanced(by: .seconds(15))
        while !enginesGone() && ContinuousClock.now < engineDeadline { Thread.sleep(forTimeInterval: 0.01) }
        guard enginesGone() else { throw RootResourceFailure.engineRemains }
        let ownedIdentities = lock.withLock { identities.sorted() }
        for uid in ownedIdentities {
            let recorded = lock.withLock { (Array(children.values), enginePIDs) }
            var owned = recorded.1
            for child in recorded.0 where try child.poll() == nil { owned.insert(child.pid) }
            guard try POSIXEngineProcesses().processes(ownedBy: uid).allSatisfy({ owned.contains($0) }) else {
                throw RootResourceFailure.foreignReservedProcess
            }
            guard sweep(uid), try POSIXEngineProcesses().processes(ownedBy: uid).isEmpty else { throw RootResourceFailure.sweepFailed }
        }
        let opened = lock.withLock { interfaces }
        let ownedRoutes = lock.withLock { routes }
        for route in ownedRoutes { try route.remove() }
        for interface in opened { interface.removeHostAddresses(); interface.close() }
        let interfaceDeadline = ContinuousClock.now.advanced(by: .seconds(5))
        while opened.contains(where: { if_nametoindex($0.name.rawValue) != 0 }) && ContinuousClock.now < interfaceDeadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        guard opened.allSatisfy({ if_nametoindex($0.name.rawValue) == 0 }) else { throw RootResourceFailure.interfaceRemains }
        for route in ownedRoutes { try route.verifyRestored() }
        lock.withLock {
            descriptors.forEach { Darwin.close($0) }
            descriptors.removeAll()
        }
        try files.cleanUp()
        lock.withLock { cleaned = true }
        if forced {
            report("cleanup", "fail", "owned-child-forced-kill")
            throw RootResourceFailure.forcedChild
        }
    }
}
#endif
