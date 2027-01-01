#if DEBUG
import Darwin
import Foundation
import RunnerTrust
import VPNCore
@testable import ZeoVPNHelperCore

/// Observe the production operations without substituting kernel identities,
/// descriptors, interface creation, address ioctls, signature checks or drops.
final class RootRuntimeProcesses: EngineProcessControl, @unchecked Sendable {
    struct IdentityFile: Sendable { let uid: UInt32; let gid: UInt32; let mode: UInt16; let size: Int64 }
    struct Launch: Sendable { let pid: Int32; let uid: UInt32; let path: String; let identityFile: IdentityFile? }
    private let lock = NSLock()
    private let system = POSIXEngineProcesses()
    private let resources: RootResources
    private let root: String
    private var pending: Set<Int32> = []
    private var tunnelPIDs: Set<Int32> = []
    private var completed: [Int32: ChildExit] = [:]
    private var launches: [Launch] = []
    private var invalidPoll = false
    private var inFlight = 0
    private var observations: [Int32: InspectedProcess] = [:]
    init(resources: RootResources, root: String) { self.resources = resources; self.root = root }
    var launched: [Launch] { lock.withLock { launches } }
    var isClean: Bool { lock.withLock { pending.isEmpty && inFlight == 0 && !invalidPoll } }
    func recordedExit(_ pid: Int32) -> ChildExit? { lock.withLock { completed[pid] } }
    func kernelObservation(_ pid: Int32) -> InspectedProcess? { lock.withLock { observations[pid] } }

    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 {
        lock.withLock { inFlight += 1 }
        defer { lock.withLock { inFlight -= 1 } }
        try resources.claim(launch.uid)
        try verifyRootStagedGeneration(launch.executablePath, root: root)
        let identityFile: IdentityFile?
        if let descriptor = launch.identityDescriptor {
            var info = stat()
            guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw RootJourneyFailure.runnerIdentity }
            identityFile = IdentityFile(uid: info.st_uid, gid: info.st_gid, mode: UInt16(info.st_mode & 0o7777), size: Int64(info.st_size))
        } else { identityFile = nil }
        let pid = try system.launchTunnel(launch)
        lock.withLock {
            pending.insert(pid)
            tunnelPIDs.insert(pid)
            launches.append(Launch(pid: pid, uid: launch.uid, path: launch.executablePath, identityFile: identityFile))
        }
        try resources.recordEngine(pid: pid, uid: launch.uid)
        observeAfterExec(pid: pid, uid: launch.uid, path: launch.executablePath)
        return pid
    }

    /// A runner that fails early (a wrong passphrase) can exit before the
    /// production code inspects it, so sample it here until it shows the
    /// dropped identity and staged path, or has exited.
    private func observeAfterExec(pid: Int32, uid: UInt32, path: String) {
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while ContinuousClock.now < deadline {
            if let inspected = system.inspect(pid), inspected.realUID == uid, inspected.effectiveUID == uid,
               inspected.executablePath == path {
                lock.withLock { observations[pid] = inspected }
                return
            }
            switch RootPreflight.presence(pid) {
            case .gone, .zombie: return
            case .present, .unknown: usleep(200)
            }
        }
    }
    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32 {
        let pid = try system.launchSweeper(uid: uid, gid: gid)
        lock.withLock { _ = pending.insert(pid) }
        return pid
    }
    func pollExit(_ pid: Int32) -> ChildExit? {
        lock.withLock {
            if let exit = completed[pid] { return exit }
            guard pending.contains(pid) else { invalidPoll = true; return nil }
            guard let exit = system.pollExit(pid) else { return nil }
            if exit == .signaled(0) { invalidPoll = true }
            pending.remove(pid)
            completed[pid] = exit
            if tunnelPIDs.remove(pid) != nil { resources.engineReaped(pid: pid) }
            return exit
        }
    }
    func inspect(_ pid: Int32) -> InspectedProcess? {
        let inspected = system.inspect(pid)
        if let inspected {
            lock.withLock {
                if let launch = launches.first(where: { $0.pid == pid }), inspected.realUID == launch.uid, inspected.effectiveUID == launch.uid {
                    observations[pid] = inspected
                }
            }
        }
        return inspected
    }
    func processes(ownedBy uid: UInt32) throws -> [Int32] { try system.processes(ownedBy: uid) }
    func killChild(_ pid: Int32) {
        lock.withLock { if pending.contains(pid) { system.killChild(pid) } }
    }
    func kill(_ pid: Int32) { system.kill(pid) }
}

struct RootRuntimeInterfaces: TunnelInterfaceProvider {
    let resources: RootResources
    func openInterface(unit: Int) throws -> any TunnelInterface {
        let interface = try POSIXTunnelInterfaces().openInterface(unit: unit)
        resources.record(interface)
        return interface
    }
}

/// The documentation resolvers of a case, which the case can change while its
/// VPNs are connected.
final class LaneResolvers: @unchecked Sendable {
    private let lock = NSLock()
    private var addresses: [IPAddressLiteral]
    init(_ addresses: [IPAddressLiteral]) { self.addresses = addresses }
    var current: [IPAddressLiteral] { lock.withLock { addresses } }
    func set(_ addresses: [IPAddressLiteral]) { lock.withLock { self.addresses = addresses } }
}

/// The production snapshot, with lane-chosen resolvers first. Empty extras
/// read exactly as the production reader.
struct LaneResolverSnapshot: NetworkSnapshotReader {
    let resolvers: LaneResolvers
    init(extra: [IPAddressLiteral]) { resolvers = LaneResolvers(extra) }
    init(_ resolvers: LaneResolvers) { self.resolvers = resolvers }
    private let system = SystemNetworkSnapshotReader()
    func attachedSubnets() -> [IPPrefix]? { system.attachedSubnets() }
    func yields(_ network: IPPrefix) -> Bool { LaterLocalNetwork.yields(network) }
    func attachedNetworks() -> [LocalNetwork]? { system.attachedNetworks() }
    func systemResolvers() -> [IPAddressLiteral]? {
        let extra = resolvers.current
        return system.systemResolvers().map { extra + $0.filter { !extra.contains($0) } }
    }
}

struct RootRuntimeEnvironment {
    let environment: EngineEnvironment
    let processes: RootRuntimeProcesses
    let channels: RootRuntimeChannels
    init(runner: URL, files: RootLaneFiles, resources: RootResources) {
        self.init(runner: runner, root: files.path, resources: resources)
    }
    /// Every case gets the production route seams, as the installed helper has
    /// them: each start is one with routes, and needs the table to be admitted.
    /// `extraResolvers` (M2 cases only) are documentation addresses the plan
    /// treats as system resolvers ahead of the real ones, so a protection
    /// route can be exercised without touching the machine's DNS.
    /// `fixtureDNS` (M3 D3c cases only) adds the production resolver store
    /// and guard table, as the root helper has. `seams` is for a case that puts
    /// one of its own in their place.
    init(runner: URL, root: String, resources: RootResources, extraResolvers: [IPAddressLiteral] = [],
         fixtureDNS: Bool = false, seams: (inout EngineEnvironment) -> Void = { _ in }) {
        let processes = RootRuntimeProcesses(resources: resources, root: root)
        let channels = RootRuntimeChannels()
        self.processes = processes
        self.channels = channels
        var environment = EngineEnvironment(
            staging: RunnerStager(source: runner.path, directory: root + "/runners", owner: 0, group: 0),
            interfaces: RootRuntimeInterfaces(resources: resources), addresses: POSIXInterfaceAddressTable(),
            directory: POSIXEngineIdentityDirectory(), processes: processes,
            channels: channels, scheduler: ThreadEngineScheduler())
        environment.networkServices = SystemNetworkServiceReader()
        Self.addNetworkSeams(to: &environment, extraResolvers: extraResolvers, fixtureDNS: fixtureDNS)
        seams(&environment)
        self.environment = environment
    }

    static func addNetworkSeams(to environment: inout EngineEnvironment, extraResolvers: [IPAddressLiteral] = [], fixtureDNS: Bool = false) {
        environment.routes = POSIXRouteTable()
        environment.interfacePresence = POSIXInterfacePresenceObserver()
        environment.networkSnapshot = LaneResolverSnapshot(extra: extraResolvers)
        if fixtureDNS {
            environment.resolverStore = { () -> any ResolverStoreSession in
                if let session = SystemResolverStoreSession() { return session }
                return UnavailableResolverStoreSession()
            }
            environment.guardTable = SystemResolverGuardTable()
        }
    }

    /// Only a case that asks for fixture DNS can reach this Mac's resolver
    /// settings. Its store is not opened here.
    static func selfTest() throws {
        var plain = EngineEnvironment.unavailable
        addNetworkSeams(to: &plain)
        guard plain.routes is POSIXRouteTable, plain.interfacePresence is POSIXInterfacePresenceObserver,
              plain.networkSnapshot is LaneResolverSnapshot, plain.resolverStore() is UnavailableResolverStoreSession,
              plain.guardTable is UnavailableGuardTable else { throw GuardFailure.executableUnsafe }
        var withDNS = EngineEnvironment.unavailable
        addNetworkSeams(to: &withDNS, fixtureDNS: true)
        guard withDNS.guardTable is SystemResolverGuardTable else { throw GuardFailure.executableUnsafe }
    }
}
#endif
