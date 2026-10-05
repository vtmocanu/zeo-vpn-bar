#if DEBUG
import Darwin
import Foundation
import RunnerTrust
@testable import ZeoVPNHelperCore

/// Observe the production operations without substituting kernel identities,
/// descriptors, interface creation, address ioctls, signature checks or drops.
final class RootRuntimeProcesses: EngineProcessControl, @unchecked Sendable {
    struct Launch: Sendable { let pid: Int32; let uid: UInt32; let path: String }
    private let lock = NSLock()
    private let system = POSIXEngineProcesses()
    private let resources: RootResources
    private var pending: Set<Int32> = []
    private var tunnelPIDs: Set<Int32> = []
    private var completed: [Int32: ChildExit] = [:]
    private var launches: [Launch] = []
    private var invalidPoll = false
    private var inFlight = 0
    init(resources: RootResources) { self.resources = resources }
    var launched: [Launch] { lock.withLock { launches } }
    var isClean: Bool { lock.withLock { pending.isEmpty && inFlight == 0 && !invalidPoll } }

    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 {
        lock.withLock { inFlight += 1 }
        defer { lock.withLock { inFlight -= 1 } }
        try resources.claim(launch.uid)
        let pid = try system.launchTunnel(launch)
        lock.withLock {
            pending.insert(pid)
            tunnelPIDs.insert(pid)
            launches.append(Launch(pid: pid, uid: launch.uid, path: launch.executablePath))
        }
        try resources.recordEngine(pid: pid, uid: launch.uid)
        return pid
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
    func inspect(_ pid: Int32) -> InspectedProcess? { system.inspect(pid) }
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

struct RootRuntimeEnvironment {
    let environment: EngineEnvironment
    let processes: RootRuntimeProcesses
    init(runner: URL, files: RootLaneFiles, resources: RootResources) {
        let processes = RootRuntimeProcesses(resources: resources)
        self.processes = processes
        environment = EngineEnvironment(
            staging: RunnerStager(source: runner.path, directory: files.path + "/runners", owner: 0, group: 0),
            interfaces: RootRuntimeInterfaces(resources: resources), addresses: POSIXInterfaceAddressTable(),
            directory: POSIXEngineIdentityDirectory(), processes: processes,
            channels: SocketTunnelChannels(), scheduler: ThreadEngineScheduler())
    }
}
#endif
