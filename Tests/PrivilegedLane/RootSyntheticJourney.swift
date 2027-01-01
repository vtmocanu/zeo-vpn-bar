#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import PrivilegedIPC
import RunnerTrust
import VPNCore
@testable import ZeoVPNHelperCore

enum RootJourneyFailure: String, Error {
    case gatewaySetup, childExit, connection, runnerIdentity, engineTeardown
}

/// Only fixture metadata crosses this channel. TLS and authentication remain
/// in the desktop processes; root never loads the fixture's crypto stack.
struct RootGatewayReady: Decodable {
    let host: String
    let port: UInt16
    let pin: String
    let identityFile: String?

    static func decode(_ body: Data, directory: String, certificate: Bool) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys).isSubset(of: ["host", "port", "pin", "identityFile"]) else {
            throw RootJourneyFailure.gatewaySetup
        }
        let ready = try JSONDecoder().decode(Self.self, from: body)
        var address = in_addr()
        guard !ready.host.contains("\0"),
              ready.host.withCString({ inet_pton(AF_INET, $0, &address) }) == 1,
              address.s_addr == UInt32(INADDR_LOOPBACK).bigEndian, ready.port > 0,
              ServerPin(rawValue: ready.pin) != nil,
              certificate ? ready.identityFile == directory + "/fixture.p12" : ready.identityFile == nil else {
            throw RootJourneyFailure.gatewaySetup
        }
        return ready
    }

    static func selfTest() throws {
        var address = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil else { throw LaneMessageError.ioFailure }
        let host = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let directory = "/fixture/desktop"
        let fields: [String: Any] = ["host": host, "port": 443,
            "pin": ServerPin.prefix + Data(repeating: 0, count: 32).base64EncodedString()]
        _ = try decode(JSONSerialization.data(withJSONObject: fields), directory: directory, certificate: false)
        var certificateFields = fields
        certificateFields["identityFile"] = directory + "/fixture.p12"
        _ = try decode(JSONSerialization.data(withJSONObject: certificateFields), directory: directory, certificate: true)
        for (key, value) in [("host", "vpn.example.com" as Any), ("host", host + "\0vpn.example.com"),
                             ("port", 0), ("pin", "invalid"), ("identityFile", "/outside/identity.p12"),
                             ("unexpected", true)] {
            var invalid = fields
            invalid[key] = value
            do {
                _ = try decode(JSONSerialization.data(withJSONObject: invalid), directory: directory, certificate: false)
                throw LaneMessageError.ioFailure
            } catch RootJourneyFailure.gatewaySetup {}
        }
        do {
            _ = try decode(JSONSerialization.data(withJSONObject: fields), directory: directory, certificate: true)
            throw LaneMessageError.ioFailure
        } catch RootJourneyFailure.gatewaySetup {}
        do {
            _ = try decode(JSONSerialization.data(withJSONObject: certificateFields), directory: directory, certificate: false)
            throw LaneMessageError.ioFailure
        } catch RootJourneyFailure.gatewaySetup {}
    }
}

/// The caller holds the invocation lock. Each journey has a separate store
/// and ownership ledger, so cleanup cannot reach another journey's resources.
func rootSyntheticJourney(
    certificate: Bool, invoking: InvokingIdentity, source: String, owner: RootResources,
    fixture: String, runner: URL, identity: RunnerCodeIdentity, killTunnel: Bool = false,
    certificateMode: SyntheticCertificateMode? = nil, cancellation: LaneCancellation? = nil,
    routes: RootRouteSliceJourney? = nil
) throws {
    guard certificateMode == nil || certificate,
          !killTunnel || certificateMode != .wrongPassphrase,
          routes == nil || (certificateMode == nil && !killTunnel),
          routes?.receipts == nil || routes?.fixtureDNS == true,
          routes?.statusSampling != true || (!certificate && routes?.observeExchange != nil) else { throw LaneMessageError.malformedHeader }
    try RootPreflight.check()
    let resources = try RootResources()
    // A failed start can leave its directory, before any clean-up knows of it.
    let files = try owner.history.withholdingOnError { try RootLaneFiles(identity: invoking) }
    var runtime: RootRuntimeEnvironment?
    var coordinator: LeaseCoordinator?
    var relay: RootAgentRelay?
    var fixtureChannel: Int32?
    var fixtureChild: LaneChild?
    var dnsActivation: RootDNSActivation?

    func spawn(agent: Bool) throws -> (LaneChild, Int32) {
        try spawnLaneDesktopChild(agent: agent, files: files, resources: resources, invoking: invoking, source: source, fixture: fixture)
    }

    func armPilot(storePath: String, ready: RootGatewayReady) throws -> Bool {
        guard let pilot = routes?.pilot else { return false }
        try pilot.arm(storePath: storePath, host: ready.host, port: ready.port, pin: ready.pin, uid: invoking.uid)
        return true
    }

    func stopFixture() throws {
        guard let fixtureChild, let fixtureChannel else { return }
        try stopLaneFixture(fixtureChild, channel: fixtureChannel)
    }

    func cleanUpOnce() throws {
        // The record goes first: a helper still up then revokes its
        // publication. A refused withdrawal is reported; the process, engine,
        // route and interface cleanup below still runs, and the run's files
        // (the unverified record among them) are kept for review.
        var withdrawal: (any Error)?
        do { try dnsActivation?.withdraw() } catch { withdrawal = error }
        // Keep the relay serving during the ledger's cooperative agent stop.
        // EOF invalidates its router, including after a forced agent kill.
        try resources.cleanUp(files: files, priorFailure: withdrawal, stopEngines: {}, enginesGone: {
            !(coordinator?.engineSupervisor.hasActiveEngines ?? false) && (runtime?.processes.isClean ?? true)
                && (relay?.hasEnded ?? true)
        }, sweep: { uid in
            guard let coordinator else {
                return (try? POSIXEngineProcesses().processes(ownedBy: uid).isEmpty) == true
            }
            return coordinator.engineSupervisor.sweep(uid: uid, gid: uid)
        })
    }
    func cleanup() throws { try owner.history.attempt(cleanUpOnce) }

    // The invocation retains this ledger, files, relay and coordinator even
    // when this journey's first cleanup attempt fails.
    owner.retainJourneyCleanup(cleanup)

    do {
        // Without pushed routes the helper only reads the table.
        let routesBefore = routes == nil ? try LaneRoutes.capture(interface: nil) : []
        func requireRoutesAsBefore() throws {
            if routes == nil { try LaneRoutes.requireUnchanged(site: "journey-whole-table", before: routesBefore) }
        }
        try files.copyProbe(from: source, invokingUID: invoking.uid)
        let (gateway, gatewayFD) = try spawn(agent: false)
        fixtureChild = gateway
        fixtureChannel = gatewayFD
        var gatewaySetup: [String: Any] = ["directory": files.desktopPath, "clientCertificate": certificate]
        if let certificateMode { gatewaySetup["certificateMode"] = certificateMode.rawValue }
        if let routes { gatewaySetup["splitIncludes"] = routes.splitIncludes }
        if routes?.fixtureDNS == true { gatewaySetup["fixtureDNS"] = true }
        if routes?.receipts != nil { gatewaySetup["answerDNS"] = true }
        if routes?.longHold == true { gatewaySetup["longHold"] = true }
        try LaneMessage(kind: .setup, body: JSONSerialization.data(withJSONObject: gatewaySetup)).write(to: gatewayFD)
        let readyMessage = try LaneMessage.read(from: gatewayFD, deadline: .now.advanced(by: .seconds(15)))
        guard readyMessage.kind == .setup else { throw noted(RootJourneyFailure.gatewaySetup) }
        let ready = try RootGatewayReady.decode(readyMessage.body, directory: files.desktopPath, certificate: certificate)
        let environment = RootRuntimeEnvironment(runner: runner, root: files.path, resources: resources,
                                                 fixtureDNS: routes?.fixtureDNS == true)
        runtime = environment
        try RootPreflight.check()
        let helper = LeaseCoordinator(root: files.storePath, expectedOwnerUID: 0,
            random: SystemCapabilityRandomSource(), fileSystem: POSIXLeaseFileSystem(), engineEnvironment: environment.environment)
        coordinator = helper
        guard helper.currentHealth().mode == .active else { throw journeyFailure("helper-not-active", nil) }
        if routes?.fixtureDNS == true {
            // Held before anything is published: cleanup withdraws whatever
            // a failed activation left.
            if try !armPilot(storePath: files.storePath, ready: ready) {
                let activation = try RootDNSActivation.acquire(storePath: files.storePath)
                dnsActivation = activation
                try activation.activate(host: ready.host, port: ready.port, pin: ready.pin)
            }
        }
        let (agent, agentFD) = try spawn(agent: true)
        do { try waitForAgentReady(descriptor: agentFD, lifetime: .seconds(15)) }
        catch { _ = try agent.killAndReap(); throw noted(error, "agent-not-ready") }
        guard let arm = identity.codeDirectoryHashes[.arm64], let x86 = identity.codeDirectoryHashes[.x86_64] else {
            throw noted(RootJourneyFailure.runnerIdentity)
        }
        let setup = AuthAgentSetup(directory: files.desktopPath, runner: runner.path,
            arm64Hash: arm.hex, x86Hash: x86.hex, host: ready.host, port: ready.port,
            pin: ready.pin, identityFile: ready.identityFile, certificateMode: certificateMode,
            statusSampling: routes?.statusSampling == true ? true : nil, longHold: routes?.longHold == true ? true : nil,
            approveOnSignal: routes?.approval == nil ? nil : true)
        let observeReply: @Sendable (Data) throws -> Void
        if let hook = routes?.observeReply { observeReply = hook } else { observeReply = { _ in } }
        let reader = RootAgentRelay(descriptor: agentFD, router: HelperServiceFactory.makeRouter(sharing: helper, clientUID: invoking.uid),
                                    observeReply: observeReply, observeExchange: routes?.observeExchange)
        relay = reader
        reader.start(lifetime: .seconds(routes?.longHold == true ? 660 : 180))
        try routes?.beforeConnect?()
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(setup)).write(to: agentFD)
        let deadline = ContinuousClock.now.advanced(by: .seconds(120))
        if certificateMode == .wrongPassphrase {
            while reader.terminalProgress == nil && !reader.hasFailed && ContinuousClock.now < deadline {
                guard cancellation?.isRequested != true else { throw RootRunFailure.interrupted }
                if let exit = try agent.poll(), exit.exitStatus != 0 { throw noted(RootJourneyFailure.childExit) }
                Thread.sleep(forTimeInterval: 0.025)
            }
            guard reader.terminalProgress == .certificateRejected, let reason = reader.certificateExitReason else {
                throw journeyFailure("wrong-passphrase-terminal", reader)
            }
            try reader.finish()
            let exitDeadline = ContinuousClock.now.advanced(by: .seconds(5))
            while try agent.poll() == nil && ContinuousClock.now < exitDeadline { Thread.sleep(forTimeInterval: 0.01) }
            func teardown(_ holds: Bool, _ condition: String) throws {
                if !holds { throw journeyFailure("wrong-passphrase-" + condition, reader, as: .engineTeardown) }
            }
            try teardown(try agent.poll() == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil), "agent-exit")
            try teardown(environment.processes.launched.count == 1, "launch-count")
            guard let launch = environment.processes.launched.first else { throw journeyFailure("wrong-passphrase-no-launch", reader, as: .engineTeardown) }
            guard let file = launch.identityFile else { throw journeyFailure("wrong-passphrase-no-identity-file", reader, as: .engineTeardown) }
            try teardown(file.uid == launch.uid && file.gid == launch.uid, "identity-file-owner")
            try teardown(file.mode == 0o400, "identity-file-mode")
            try teardown((1...30_720).contains(file.size), "identity-file-size")
            try teardown(environment.channels.startCount == 1, "channel-start-count")
            guard let process = environment.processes.kernelObservation(launch.pid) else {
                throw journeyFailure("wrong-passphrase-no-kernel-observation", reader, as: .engineTeardown)
            }
            try teardown(process.realUID == launch.uid && process.effectiveUID == launch.uid, "runner-uid")
            try teardown(process.executablePath == launch.path, "runner-path")
            try teardown(!helper.engineSupervisor.hasActiveEngines, "engines-active")
            try teardown(environment.processes.isClean, "processes-not-clean")
            try teardown(try POSIXEngineProcesses().processes(ownedBy: launch.uid).isEmpty, "uid-not-empty")
            try teardown(resources.interfaceNames.count == 1, "interface-count")
            try teardown(resources.interfaceNames.allSatisfy({ if_nametoindex($0) == 0 }), "interface-remains")
            try teardown(helper.currentHealth().activeLeaseCount == 0, "lease-remains")
            try requireRoutesAsBefore()
            try waitForFixedProgress(descriptor: gatewayFD, code: "certificate-rejected-at-fixture", lifetime: .seconds(30))
            try stopFixture()
            try cleanup()
            reader.invalidate()
            // Closed enum only, never framework or gateway text.
            report("certificate-exit-reason", "measured", reason.rawValue)
            if reason == .engineExited { report("certificate-diagnostic", "explained", "generic-engine-exited-for-wrong-passphrase") }
            report("engine-certificate-wrong-passphrase", "pass", "targeted-auth-bypass-fd5-owned-0400-no-certificate-cookie-cleanup")
            return
        }
        while !reader.hasConnected && !reader.hasFailed && reader.terminalProgress == nil && ContinuousClock.now < deadline {
            guard cancellation?.isRequested != true else { throw RootRunFailure.interrupted }
            guard try agent.poll() == nil else { throw journeyFailure("agent-exited-before-connect", reader, as: .childExit) }
            guard try gateway.poll() == nil else { throw journeyFailure("gateway-exited-before-connect", reader, as: .childExit) }
            Thread.sleep(forTimeInterval: 0.025)
        }
        guard reader.hasConnected, !reader.hasFailed, reader.terminalProgress == nil else { throw journeyFailure("initial-connect", reader) }
        try waitForFixedProgress(descriptor: gatewayFD, code: "tunnel-established", lifetime: .seconds(15))
        // From here the receipt log is the gateway channel's only reader.
        routes?.receipts?.start(gatewayFD)
        let launches = environment.processes.launched
        guard launches.count == 1, let launch = launches.first,
              let process = environment.processes.inspect(launch.pid),
              process.realUID == launch.uid, process.effectiveUID == launch.uid,
              process.executablePath == launch.path else { throw noted(RootJourneyFailure.runnerIdentity) }
        try RunnerVerifier.installed().verifyRunningProcess(launch.pid)
        try verifyRootStagedGeneration(launch.path, root: files.path)
        let interfaceNames = resources.interfaceNames
        guard interfaceNames.count == 1, interfaceNames.allSatisfy({ if_nametoindex($0) != 0 }) else {
            throw journeyFailure("tunnel-interface", reader)
        }
        try KernelInterfaceSnapshot.read(interfaceNames[0]).requireHostAddresses(
            routes?.hostAddresses ?? [IPAddressLiteral(rawValue: "192.0.2.10")!], mtu: 1400)
        routes?.approval?.send = { try agent.requestApproval() }
        if routes == nil { try LaneRoutes.requireOnlyHostRows(on: interfaceNames[0]) }
        try routes?.afterUp(interfaceNames[0], files.path, launch.pid, launch.uid)
        if certificate {
            guard let file = launch.identityFile, file.uid == launch.uid, file.gid == launch.uid,
                  file.mode == 0o400, (1...30_720).contains(file.size), environment.channels.startCount == 1 else {
                throw noted(RootJourneyFailure.runnerIdentity)
            }
        }
        if certificateMode == .reconnect {
            try LaneMessage(kind: .progress, body: Data("reconnect".utf8)).write(to: gatewayFD)
            try waitForFixedProgress(descriptor: gatewayFD, code: "reconnect-authenticated", lifetime: .seconds(30))
            let reconnectDeadline = ContinuousClock.now.advanced(by: .seconds(30))
            while !reader.isReconnecting && !reader.hasFailed && reader.terminalProgress == nil && ContinuousClock.now < reconnectDeadline {
                guard cancellation?.isRequested != true else { throw RootRunFailure.interrupted }
                Thread.sleep(forTimeInterval: 0.025)
            }
            guard reader.isReconnecting, !reader.hasFailed, reader.terminalProgress == nil else { throw journeyFailure("reconnect-start", reader) }
            try LaneMessage(kind: .progress, body: Data("finish-reconnect".utf8)).write(to: gatewayFD)
            try waitForFixedProgress(descriptor: gatewayFD, code: "tunnel-reconnected", lifetime: .seconds(30))
            let metadataDeadline = ContinuousClock.now.advanced(by: .seconds(30))
            while !reader.hasReconnected && !reader.hasFailed && reader.terminalProgress == nil && ContinuousClock.now < metadataDeadline {
                guard cancellation?.isRequested != true else { throw RootRunFailure.interrupted }
                Thread.sleep(forTimeInterval: 0.025)
            }
            guard reader.hasReconnected, !reader.hasFailed, reader.terminalProgress == nil,
                  environment.processes.launched.count == 1,
                  let reconnected = environment.processes.inspect(launch.pid),
                  reconnected.identity == process.identity, reconnected.realUID == launch.uid,
                  reconnected.effectiveUID == launch.uid, reconnected.executablePath == launch.path else {
                throw noted(RootJourneyFailure.runnerIdentity)
            }
            try RunnerVerifier.installed().verifyRunningProcess(launch.pid)
            try KernelInterfaceSnapshot.read(interfaceNames[0]).requireHostAddresses([IPAddressLiteral(rawValue: "192.0.2.10")!], mtu: 1400)
            if routes == nil { try LaneRoutes.requireOnlyHostRows(on: interfaceNames[0]) }
        }
        let engineEnds = killTunnel || routes?.expectsEngineEnd == true
        if engineEnds {
            if killTunnel { environment.processes.killChild(launch.pid) }
            let exitDeadline = ContinuousClock.now.advanced(by: .seconds(20))
            while try agent.poll() == nil && ContinuousClock.now < exitDeadline { Thread.sleep(forTimeInterval: 0.01) }
            guard try agent.poll() == LaneChildOutcome(forced: false, exitStatus: 70, signal: nil) else { throw noted(RootJourneyFailure.childExit) }
            try reader.finish(expectedAgentFailure: true)
            guard reader.terminalProgress == .failed else { throw noted(RootJourneyFailure.engineTeardown) }
        } else {
            let outcome = try agent.stop()
            guard outcome == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw noted(RootJourneyFailure.childExit, "agent-" + outcome.text) }
            try reader.finish()
            guard reader.terminalProgress == .disconnected else { throw noted(RootJourneyFailure.engineTeardown, reader.stateLabel) }
        }
        let teardownDeadline = ContinuousClock.now.advanced(by: .seconds(15))
        while (helper.engineSupervisor.hasActiveEngines || !environment.processes.isClean) && ContinuousClock.now < teardownDeadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        guard !helper.engineSupervisor.hasActiveEngines else { throw noted(RootJourneyFailure.engineTeardown, "engine-remains") }
        guard environment.processes.isClean else { throw noted(RootJourneyFailure.engineTeardown, "processes-not-clean") }
        guard try POSIXEngineProcesses().processes(ownedBy: launch.uid).isEmpty else { throw noted(RootJourneyFailure.engineTeardown, "processes-remain") }
        guard interfaceNames.allSatisfy({ if_nametoindex($0) == 0 }) else { throw noted(RootJourneyFailure.engineTeardown, "interface-remains") }
        if engineEnds {
            guard environment.processes.recordedExit(launch.pid) == .signaled(SIGKILL) else { throw noted(RootJourneyFailure.engineTeardown) }
        }
        try requireRoutesAsBefore()
        try routes?.afterTeardown(files.path)
        try stopFixture()
        if let receipts = routes?.receipts {
            guard receipts.join(), routes?.gradeReceiptFaults == true || !receipts.snapshot.malformed else { throw noted(RootJourneyFailure.gatewaySetup) }
        }
        try cleanup()
        reader.invalidate()
        if killTunnel { report("runner-sigkill-detach", "pass", "supervisor-reaped-sigkill-interface-disappeared-before-cleanup") }
        else if let routes { if let reason = routes.passReason { report(routes.caseName, "pass", reason) } }
        else if certificateMode == .reconnect { report("engine-certificate-reconnect", "pass", "fd5-owned-0400-second-tls-runtime-metadata-same-runner-kernel-host-mtu-cleanup") }
        else { report(certificate ? "synthetic-certificate" : "synthetic-password", "pass", "real-auth-drop-tunnel-kernel-identity-clean-disconnect") }
    } catch {
        let failure = error
        do { try cleanup() }
        catch {
            relay?.invalidate()
            report("synthetic-cleanup", "fail", "owned-resource-cleanup-incomplete")
            throw error
        }
        relay?.invalidate()
        throw failure
    }
}
/// Spawns the desktop auth agent (the copied probe, verified first) or the
/// gateway fixture as the invoking user, over a fresh socket pair whose
/// parent end `resources` owns. Shared by the single and the M2 journeys.
func spawnLaneDesktopChild(agent: Bool, files: RootLaneFiles, resources: RootResources, invoking: InvokingIdentity,
                           source: String, fixture: String) throws -> (child: LaneChild, channel: Int32) {
    let executable = agent ? files.probePath : fixture
    if agent { try files.verifyProbe(source: source, invokingUID: invoking.uid) }
    let executableFD = try LaneFiles.openExecutable(executable, invokingUID: invoking.uid)
    Darwin.close(executableFD)
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    var transferred = false
    defer {
        Darwin.close(pair[1])
        if !transferred { Darwin.close(pair[0]) }
    }
    try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 15) }
    let pid = executable.withCString {
        agent ? zeovpn_lane_spawn_desktop_auth_agent($0, invoking.uid, invoking.gid, pair[1])
            : zeovpn_lane_spawn_desktop_fixture($0, invoking.uid, invoking.gid, pair[1])
    }
    guard pid > 0 else { throw LaneMessageError.ioFailure }
    let child = LaneChild(pid: pid)
    do { try resources.record(child, uid: nil) }
    catch { _ = try? child.killAndReap(); throw error }
    resources.record(descriptor: pair[0])
    transferred = true
    return (child, pair[0])
}

/// Stops a gateway fixture cooperatively; it must exit 0 unforced.
func stopLaneFixture(_ child: LaneChild, channel: Int32) throws {
    if try child.poll() == nil {
        try LaneMessage(kind: .stop).write(to: channel)
        guard shutdown(channel, SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
    }
    let outcome = try child.poll()
    guard outcome == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else {
        throw noted(RootJourneyFailure.childExit, "gateway-" + (outcome?.text ?? "still-runs"))
    }
}

/// Writes down where a case ended, because many places share one failure, and
/// what was found there: fixed words and numbers only. It hands the failure on
/// and changes no result.
func noted<Failure: Error>(_ failure: Failure, _ found: String = "", file: StaticString = #fileID, line: UInt = #line) -> Failure {
    let place = "\(file)".split(separator: "/").last?.split(separator: ".").first ?? "unknown"
    report("stopped-at", "observed", "\(place)-line-\(line)" + (found.isEmpty ? "" : "-" + found))
    return failure
}

extension LaneChildOutcome {
    /// Numbers only: how the child ended.
    var text: String { "exit-\(exitStatus.map(String.init) ?? "none")-signal-\(signal.map(String.init) ?? "none")\(forced ? "-forced" : "")" }
}

/// Names the failing journey step and the relay's fixed state before throwing.
func journeyFailure(_ step: String, _ reader: RootAgentRelay?, as failure: RootJourneyFailure = .connection) -> RootJourneyFailure {
    report("journey-step", "fail", step + (reader.map { ":" + $0.stateLabel } ?? ""))
    return failure
}
#endif
