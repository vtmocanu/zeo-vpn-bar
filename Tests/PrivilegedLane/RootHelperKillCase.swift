#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import RunnerTrust
import VPNCore
@testable import ZeoVPNHelperCore

enum HelperKillFailure: String, Error { case snapshot, survived, retainedFile, recovery }

func rootHelperKillCase(invoking: InvokingIdentity, source: String, runner: URL,
                        owner: RootResources, cancellation: LaneCancellation,
                        networkBeforeKill: ((RootDriverSnapshot, RootDriverConnection) throws -> Void)? = nil,
                        networkAfterKill: ((RootDriverSnapshot) throws -> Void)? = nil,
                        routes: RootRouteSliceCrash? = nil) throws {
    guard routes == nil || (networkBeforeKill == nil && networkAfterKill == nil) else {
        throw LaneMessageError.malformedHeader
    }
    try RootPreflight.check()
    // Installed here, not by each caller: the network spike role reaches this
    // case without the root-cases setup. Reinstalling the same pins is a no-op.
    _ = try installDevelopmentRunnerIdentity(at: runner)
    let identity = try RunnerVerifier.installed()
    guard let pins = RunnerIdentityRegistry.installed,
          let arm64 = pins.codeDirectoryHashes[.arm64], let x86 = pins.codeDirectoryHashes[.x86_64] else {
        throw RootJourneyFailure.runnerIdentity
    }
    let resources = try RootResources()
    // A failed start can leave its directory, before any clean-up knows of it.
    let files = try owner.history.withholdingOnError { try RootLaneFiles(identity: invoking) }
    let fixturePath = URL(fileURLWithPath: source).deletingLastPathComponent().appendingPathComponent("ZeoVPNPrivilegedGatewayFixture").path
    var driver: LaneChild?
    var connection: RootDriverConnection?
    var relay: RootAgentRelay?
    var snapshot: RootDriverSnapshot?
    var recovery: LeaseCoordinator?
    var recoveryRuntime: RootRuntimeEnvironment?
    var dnsActivation: RootDNSActivation?

    func spawn(_ role: Int) throws -> (LaneChild, Int32) {
        let executable = role == 0 ? fixturePath : source
        let check = try LaneFiles.openExecutable(executable, invokingUID: invoking.uid)
        Darwin.close(check)
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        var transferred = false
        defer { Darwin.close(pair[1]); if !transferred { Darwin.close(pair[0]) } }
        try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 30) }
        let pid = executable.withCString { path in
            switch role {
            case 0: zeovpn_lane_spawn_desktop_fixture(path, invoking.uid, invoking.gid, pair[1])
            case 1: zeovpn_lane_spawn_desktop_auth_agent(path, invoking.uid, invoking.gid, pair[1])
            default: zeovpn_lane_spawn_root_helper(path, pair[1])
            }
        }
        guard pid > 0 else { throw LaneMessageError.ioFailure }
        let child = LaneChild(pid: pid)
        do { try resources.record(child, uid: nil) }
        catch { _ = try? child.killAndReap(); throw error }
        resources.record(descriptor: pair[0]); transferred = true
        return (child, pair[0])
    }
    func orphanGone(_ value: RootDriverSnapshot) throws -> Bool {
        let current = POSIXEngineProcesses().inspect(value.p)
        let identitiesEmpty = try POSIXEngineProcesses().processes(ownedBy: value.u).isEmpty
        return current?.identity != value.identity
            && identitiesEmpty
            && if_nametoindex(value.interface) == 0
    }
    func reportDepartureFailure(_ value: RootDriverSnapshot) {
        if POSIXEngineProcesses().inspect(value.p)?.identity == value.identity {
            report("helper-kill-and-restart", "fail", "orphaned-runner-survived")
        } else if (try? POSIXEngineProcesses().processes(ownedBy: value.u).isEmpty) != true {
            report("helper-kill-and-restart", "fail", "owned-uid-not-empty")
        } else {
            report("helper-kill-and-restart", "fail", "orphaned-interface-remained")
        }
    }
    func knownEnginesGone() -> Bool {
        if let snapshot { return (try? orphanGone(snapshot)) == true }
        var info = stat()
        // EngineSupervisor.reserve:460 requires reserveEngine's persisted
        // intent (LeaseCoordinator:644-655) before run reaches launchTunnel:385.
        // PID/start identity is added later at EngineSupervisor:406; the
        // persisted UID/unit intent already makes the engine visible here.
        if lstat(files.storePath + "/journal.json", &info) != 0 { return errno == ENOENT }
        guard let journal = try? readOwnedLaneJournal(files.path) else { return false }
        return journal.leases.compactMap(\.engine).allSatisfy {
            (try? POSIXEngineProcesses().processes(ownedBy: $0.engineUID).isEmpty) == true
                && if_nametoindex("utun\($0.interfaceUnit)") == 0
        }
    }
    func cleanUpOnce() throws {
        // The record goes first: a helper still up then revokes its
        // publication. A refused withdrawal is reported; the process, engine,
        // route and interface cleanup below still runs, and the run's files
        // (the unverified record among them) are kept for review.
        var withdrawal: (any Error)?
        do { try dnsActivation?.withdraw() } catch { withdrawal = error }
        if let driver, try driver.poll() == nil { _ = try driver.stop() }
        if let value = snapshot, !(try orphanGone(value)) {
            let deadline = ContinuousClock.now.advanced(by: .seconds(15))
            while !(try orphanGone(value)) && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
            if !(try orphanGone(value)) {
                owner.history.withhold()
                reportDepartureFailure(value)
                let processes = POSIXEngineProcesses()
                guard let current = processes.inspect(value.p), current.identity == value.identity,
                      current.realUID == value.u, current.effectiveUID == value.u,
                      try Set(processes.processes(ownedBy: value.u)) == [value.p] else {
                    throw RootResourceFailure.foreignReservedProcess
                }
                var environment = EngineEnvironment.unavailable
                environment.directory = POSIXEngineIdentityDirectory(); environment.processes = processes
                guard EngineSupervisor(environment: environment).sweep(uid: value.u, gid: value.u) else { throw RootResourceFailure.sweepFailed }
            }
        }
        if let value = snapshot, (try? orphanGone(value)) == true { resources.engineReaped(pid: value.p) }
        relay?.invalidate(); connection?.invalidate()
        try resources.cleanUp(files: files, priorFailure: withdrawal, stopEngines: {}, enginesGone: {
            knownEnginesGone() && !(recovery?.engineSupervisor.hasActiveEngines ?? false)
                && (recoveryRuntime?.processes.isClean ?? true)
        }, sweep: { uid in
            var environment = EngineEnvironment.unavailable
            environment.directory = POSIXEngineIdentityDirectory(); environment.processes = POSIXEngineProcesses()
            return EngineSupervisor(environment: environment).sweep(uid: uid, gid: uid)
        })
    }
    func cleanup() throws { try owner.history.attempt(cleanUpOnce) }
    owner.retainJourneyCleanup(cleanup)
    // The measurements compare the table themselves.
    let comparesRoutes = routes == nil && networkBeforeKill == nil && networkAfterKill == nil
    do {
        let routesBefore = comparesRoutes ? try LaneRoutes.capture(interface: nil) : []
        let (gateway, gatewayFD) = try spawn(0)
        // The S7 crash case lets the tunnel come up with the includes pushed;
        // every other caller holds CSTP before the tunnel is up.
        var gatewaySetup: [String: Any] = ["directory": files.desktopPath, "clientCertificate": true]
        if let routes { gatewaySetup["splitIncludes"] = routes.splitIncludes }
        else { gatewaySetup["certificateMode"] = SyntheticCertificateMode.helperCrash.rawValue }
        if routes?.fixtureDNS == true { gatewaySetup["fixtureDNS"] = true }
        try LaneMessage(kind: .setup, body: JSONSerialization.data(withJSONObject: gatewaySetup)).write(to: gatewayFD)
        let readyFrame = try LaneMessage.read(from: gatewayFD, deadline: .now.advanced(by: .seconds(15)))
        guard readyFrame.kind == .setup else { throw LaneMessageError.unknownKind }
        let ready = try RootGatewayReady.decode(readyFrame.body, directory: files.desktopPath, certificate: true)
        let (helper, helperFD) = try spawn(2)
        driver = helper
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(RootDriverSetup(root: files.path, uid: invoking.uid, gid: invoking.gid,
            fixtureDNS: routes?.fixtureDNS == true ? true : nil))).write(to: helperFD)
        try waitForFixedProgress(descriptor: helperFD, code: "driver-ready", lifetime: .seconds(30))
        // The driver's coordinator created the store; the record must be in
        // place before the agent connects.
        if routes?.fixtureDNS == true {
            // Held before anything is published: cleanup withdraws whatever
            // a failed activation left.
            var armed = false
            if let pilot = routes?.pilot {
                try pilot.arm(storePath: files.storePath, host: ready.host, port: ready.port, pin: ready.pin, uid: invoking.uid)
                armed = true
            }
            if !armed {
                let activation = try RootDNSActivation.acquire(storePath: files.storePath)
                dnsActivation = activation
                try activation.activate(host: ready.host, port: ready.port, pin: ready.pin)
            }
        }
        let remote = RootDriverConnection(descriptor: helperFD)
        connection = remote
        let (agent, agentFD) = try spawn(1)
        try waitForAgentReady(descriptor: agentFD, lifetime: .seconds(15))
        let observeReply: @Sendable (Data) throws -> Void
        if let hook = routes?.observeReply { observeReply = hook } else { observeReply = { _ in } }
        let reader = RootAgentRelay(descriptor: agentFD, driver: remote, observeReply: observeReply)
        relay = reader; reader.start()
        let setup = AuthAgentSetup(directory: files.desktopPath, runner: runner.path,
            arm64Hash: arm64.hex, x86Hash: x86.hex,
            host: ready.host, port: ready.port, pin: ready.pin, identityFile: ready.identityFile)
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(setup)).write(to: agentFD)
        let heldDeadline = ContinuousClock.now.advanced(by: .seconds(120))
        var held = false
        if routes != nil {
            // Up, with the fixture still holding the tunnel until told to stop.
            while ContinuousClock.now < heldDeadline && !reader.hasConnected {
                if cancellation.isRequested { throw RootRunFailure.interrupted }
                guard !reader.hasFailed, reader.terminalProgress == nil,
                      try helper.poll() == nil, try gateway.poll() == nil, try agent.poll() == nil else { throw HelperKillFailure.snapshot }
                Thread.sleep(forTimeInterval: 0.025)
            }
            guard reader.hasConnected else { throw HelperKillFailure.snapshot }
            try waitForFixedProgress(descriptor: gatewayFD, code: "tunnel-established", lifetime: .seconds(15))
            held = true
        }
        while !held && ContinuousClock.now < heldDeadline {
            if cancellation.isRequested { throw RootRunFailure.interrupted }
            guard !reader.hasConnected, !reader.hasFailed, reader.terminalProgress == nil,
                  try helper.poll() == nil, try gateway.poll() == nil, try agent.poll() == nil else { throw HelperKillFailure.snapshot }
            var input = pollfd(fd: gatewayFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&input, 1, 100)
            if ready < 0 && errno == EINTR { continue }
            guard ready >= 0 else { throw LaneMessageError.ioFailure }
            if ready > 0 {
                try waitForFixedProgress(descriptor: gatewayFD, code: "cstp-connect-held", lifetime: .seconds(30))
                held = true; break
            }
        }
        guard held else { throw HelperKillFailure.snapshot }
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        guard reader.hasConnected == (routes != nil), !reader.hasFailed, reader.terminalProgress == nil,
              try helper.poll() == nil, try gateway.poll() == nil, try agent.poll() == nil else { throw HelperKillFailure.snapshot }
        let value = try remote.snapshot()
        try resources.adoptDriverEngine(helper, snapshot: value)
        snapshot = value
        try identity.verifyRunningProcess(value.p)
        guard if_nametoindex(value.interface) != 0 else { throw HelperKillFailure.snapshot }
        try networkBeforeKill?(value, remote)
        // Decisive pre-crash evidence on the live owned utun, the fixture still holding.
        try routes?.beforeKill(value.interface, files.path, value.p, value.u)
        let before = try readOwnedLaneJournal(files.path)
        guard let lease = before.leases.first(where: { $0.leaseID.rawValue == value.l }),
              lease.engine?.process == value.identity, lease.engine?.engineUID == value.u else { throw HelperKillFailure.retainedFile }
        let certificatePath = files.storePath + "/leases/" + value.l + "/client.p12"
        var retained = stat()
        func requireRetainedFile() throws {
            // With the tunnel up the helper has already unlinked the identity
            // at TLS connect (EngineSupervisor .tlsConnected), so the S7 crash
            // case requires it absent; the pre-up kill case requires it kept.
            if routes != nil {
                guard lstat(certificatePath, &retained) != 0, errno == ENOENT else { throw HelperKillFailure.retainedFile }
                return
            }
            guard lstat(certificatePath, &retained) == 0, retained.st_mode & S_IFMT == S_IFREG,
                  retained.st_mode & 0o7777 == 0o400, retained.st_uid == value.u, retained.st_gid == value.u else { throw HelperKillFailure.retainedFile }
        }
        try requireRetainedFile()
        let killedAt = ContinuousClock.now
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        guard try helper.killForCrashCase() == LaneChildOutcome(forced: false, exitStatus: nil, signal: SIGKILL) else { throw HelperKillFailure.snapshot }
        let eofDeadline = killedAt.advanced(by: .seconds(15))
        while !(try orphanGone(value)) && ContinuousClock.now < eofDeadline { Thread.sleep(forTimeInterval: 0.01) }
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        guard try orphanGone(value) else {
            reportDepartureFailure(value)
            throw HelperKillFailure.survived
        }
        resources.engineReaped(pid: value.p)
        try networkAfterKill?(value)
        // Whether the kernel already purged the tunnel routes with the utun,
        // observed after the driver is reaped and before any recovery runs.
        let presentBeforeRecovery = try routes?.presentBeforeRecovery()
        let crashed = try readOwnedLaneJournal(files.path)
        guard crashed.leases.first(where: { $0.leaseID.rawValue == value.l })?.engine?.process == value.identity else { throw HelperKillFailure.retainedFile }
        try requireRetainedFile()
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        if routes == nil { report("helper-crash-retained-state", "pass", "owned-0400-identity-and-engine-journal-present-before-recovery") }
        let runtime = RootRuntimeEnvironment(runner: runner, root: files.path, resources: resources,
                                             fixtureDNS: routes?.fixtureDNS == true)
        recoveryRuntime = runtime
        try RootPreflight.check()
        let restarted = LeaseCoordinator(root: files.storePath, expectedOwnerUID: 0,
            random: SystemCapabilityRandomSource(), fileSystem: POSIXLeaseFileSystem(), engineEnvironment: runtime.environment)
        recovery = restarted
        // Startup recovery's own result, before the separate leaseRecover request can rewrite the journal.
        if let routes { try routes.afterRecovery(files.path) }
        let after = try readOwnedLaneJournal(files.path)
        guard after.leases.allSatisfy({ $0.engine == nil }), !after.quarantinedIdentities.contains(value.u),
              lstat(certificatePath, &retained) != 0, errno == ENOENT,
              runtime.processes.isClean, !restarted.engineSupervisor.hasActiveEngines,
              try orphanGone(value) else { throw HelperKillFailure.recovery }
        let removal = restarted.handle(operation: .leaseRecover,
            payload: PayloadEncoders.leaseRecoverRequestPayload(LeaseRecoverRequest(profileID: lease.profileID, operationID: lease.createOperationID)),
            requestID: RequestID(), negotiatedVersion: 2, connection: EngineConnectionToken())
        guard case .success = removal, try readOwnedLaneJournal(files.path).leases.isEmpty else { throw HelperKillFailure.recovery }
        if comparesRoutes { try LaneRoutes.requireUnchanged(site: "helper-kill-whole-table", before: routesBefore) }
        try LaneMessage(kind: .stop).write(to: gatewayFD)
        guard shutdown(gatewayFD, SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
        let endDeadline = ContinuousClock.now.advanced(by: .seconds(5))
        while try gateway.poll() == nil && ContinuousClock.now < endDeadline { Thread.sleep(forTimeInterval: 0.01) }
        guard try gateway.poll()?.exitStatus == 0 else { throw LaneChildError.waitFailed }
        try cleanup()
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        if let routes { report(routes.caseName, "pass", routes.passReason(presentBeforeRecovery ?? false)) }
        else { report("helper-kill-and-restart", "pass", "pre-up-cstp-eof-departure-and-production-startup-identity-journal-uid-recovery") }
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("helper-crash-cleanup", "fail", "owned-resource-cleanup-incomplete"); throw error }
        throw failure
    }
}
#endif
