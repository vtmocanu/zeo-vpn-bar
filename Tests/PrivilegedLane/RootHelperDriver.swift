#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

func runRootHelperDriver() throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    guard CommandLine.arguments.count == 2, zeovpn_lane_root_parent(3) == 0 else { throw GuardFailure.invokingIdentity }
    let installed = try RootInstalledProducts()
    guard let parent = POSIXEngineProcesses().inspect(getppid()), parent.realUID == 0, parent.effectiveUID == 0,
          parent.executablePath == installed.directory + "/ZeoVPNPrivilegedLane" else { throw GuardFailure.invokingIdentity }
    try LaneMessage.configureSocket(3, timeoutSeconds: 30)
    let message = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(15)))
    guard message.kind == .setup else { throw LaneMessageError.unknownKind }
    let setup = try RootDriverSetup.decode(message.body)
    guard InvokingIdentity.accountMatches(uid: setup.uid, gid: setup.gid) else { throw GuardFailure.invokingIdentity }
    try RootPreflight.verifyParent()
    var rootInfo = stat()
    var desktopInfo = stat()
    guard lstat(setup.root, &rootInfo) == 0, rootInfo.st_uid == 0, rootInfo.st_gid == 0,
          rootInfo.st_mode & S_IFMT == S_IFDIR, rootInfo.st_mode & 0o7777 == 0o755,
          lstat(setup.root + "/desktop", &desktopInfo) == 0, desktopInfo.st_uid == setup.uid,
          desktopInfo.st_gid == setup.gid, desktopInfo.st_mode & S_IFMT == S_IFDIR,
          desktopInfo.st_mode & 0o7777 == 0o700 else { throw LaneFileFailure.unsafe }
    _ = try installDevelopmentRunnerIdentity(at: installed.runner)
    let resources = try RootResources()
    let runtime = RootRuntimeEnvironment(runner: installed.runner, root: setup.root, resources: resources,
                                         routeSlice: setup.routeSlice == true, fixtureDNS: setup.fixtureDNS == true)
    try RootPreflight.check()
    let coordinator = LeaseCoordinator(root: setup.root + "/store", expectedOwnerUID: 0,
        random: SystemCapabilityRandomSource(), fileSystem: POSIXLeaseFileSystem(), engineEnvironment: runtime.environment)
    guard coordinator.currentHealth().mode == .active else { throw RootJourneyFailure.connection }
    let router = HelperServiceFactory.makeRouter(sharing: coordinator, clientUID: setup.uid)
    defer { router.connectionInvalidated() }
    try LaneMessage(kind: .progress, body: Data("driver-ready".utf8)).write(to: 3)
    let deadline = ContinuousClock.now.advanced(by: .seconds(180))
    while true {
        let request = try LaneMessage.read(from: 3, deadline: deadline)
        switch request.kind {
        case .helperRequest:
            let (reply, error) = router.handle(request.body)
            guard error == nil, let reply else { throw LaneMessageError.ioFailure }
            try LaneMessage(kind: .helperReply, body: reply).write(to: 3)
        case .setup:
            guard [Data("snapshot".utf8), Data("network-spike-addresses".utf8)].contains(request.body), runtime.channels.startCount == 1,
                  runtime.processes.launched.count == 1, let launch = runtime.processes.launched.first,
                  let process = runtime.processes.inspect(launch.pid), process.realUID == launch.uid,
                  process.effectiveUID == launch.uid, process.executablePath == launch.path,
                  let file = launch.identityFile, file.uid == launch.uid, file.gid == launch.uid, file.mode == 0o400 else {
                throw RootJourneyFailure.runnerIdentity
            }
            let journal = try readOwnedLaneJournal(setup.root)
            guard journal.leases.count == 1, let lease = journal.leases.first, let engine = lease.engine,
                  engine.process == process.identity, engine.engineUID == launch.uid else { throw RootJourneyFailure.runnerIdentity }
            let snapshot = RootDriverSnapshot(p: launch.pid, u: launch.uid, s: process.identity.startSeconds,
                m: process.identity.startMicroseconds, t: engine.interfaceUnit, l: lease.leaseID.rawValue)
            if request.body == Data("network-spike-addresses".utf8) { try resources.configureNetworkSpikeInterface(snapshot) }
            try LaneMessage(kind: .progress, body: JSONEncoder().encode(snapshot)).write(to: 3)
        default: throw LaneMessageError.unknownKind
        }
    }
}
#endif
