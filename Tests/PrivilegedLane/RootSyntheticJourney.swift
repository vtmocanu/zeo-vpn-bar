#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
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
    certificate: Bool, invoking: InvokingIdentity, source: String,
    fixture: String, runner: URL, identity: RunnerCodeIdentity
) throws {
    try RootPreflight.check()
    let resources = try RootResources()
    let files = try RootLaneFiles(identity: invoking)
    var runtime: RootRuntimeEnvironment?
    var coordinator: LeaseCoordinator?
    var relay: RootAgentRelay?
    var fixtureChannel: Int32?
    var fixtureChild: LaneChild?

    func spawn(agent: Bool) throws -> (LaneChild, Int32) {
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

    func stopFixture() throws {
        guard let fixtureChild, let fixtureChannel else { return }
        if try fixtureChild.poll() == nil {
            try LaneMessage(kind: .stop).write(to: fixtureChannel)
            guard shutdown(fixtureChannel, SHUT_WR) == 0 else { throw LaneMessageError.ioFailure }
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while try fixtureChild.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        }
        guard try fixtureChild.poll() == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else {
            throw RootJourneyFailure.childExit
        }
    }

    func cleanup() throws {
        // Keep the relay serving during the ledger's cooperative agent stop.
        // EOF invalidates its router, including after a forced agent kill.
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: {
            !(coordinator?.engineSupervisor.hasActiveEngines ?? false) && (runtime?.processes.isClean ?? true)
                && (relay?.hasEnded ?? true)
        }, sweep: { uid in
            guard let coordinator else {
                return (try? POSIXEngineProcesses().processes(ownedBy: uid).isEmpty) == true
            }
            return coordinator.engineSupervisor.sweep(uid: uid, gid: uid)
        })
    }

    do {
        try files.copyProbe(from: source, invokingUID: invoking.uid)
        let (gateway, gatewayFD) = try spawn(agent: false)
        fixtureChild = gateway
        fixtureChannel = gatewayFD
        try LaneMessage(kind: .setup, body: JSONSerialization.data(withJSONObject:
            ["directory": files.desktopPath, "clientCertificate": certificate])).write(to: gatewayFD)
        let readyMessage = try LaneMessage.read(from: gatewayFD, deadline: .now.advanced(by: .seconds(15)))
        guard readyMessage.kind == .setup else { throw RootJourneyFailure.gatewaySetup }
        let ready = try RootGatewayReady.decode(readyMessage.body, directory: files.desktopPath, certificate: certificate)
        let environment = RootRuntimeEnvironment(runner: runner, files: files, resources: resources)
        runtime = environment
        let helper = LeaseCoordinator(root: files.storePath, expectedOwnerUID: 0,
            random: SystemCapabilityRandomSource(), fileSystem: POSIXLeaseFileSystem(), engineEnvironment: environment.environment)
        coordinator = helper
        guard helper.currentHealth().mode == .active else { throw RootJourneyFailure.connection }
        let (agent, agentFD) = try spawn(agent: true)
        do { try waitForAgentReady(descriptor: agentFD, lifetime: .seconds(15)) }
        catch { _ = try agent.killAndReap(); throw error }
        guard let arm = identity.codeDirectoryHashes[.arm64], let x86 = identity.codeDirectoryHashes[.x86_64] else {
            throw RootJourneyFailure.runnerIdentity
        }
        let setup = AuthAgentSetup(directory: files.desktopPath, runner: runner.path,
            arm64Hash: arm.hex, x86Hash: x86.hex, host: ready.host, port: ready.port,
            pin: ready.pin, identityFile: ready.identityFile)
        let reader = RootAgentRelay(descriptor: agentFD, router: HelperServiceFactory.makeRouter(sharing: helper))
        relay = reader
        reader.start()
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(setup)).write(to: agentFD)
        let deadline = ContinuousClock.now.advanced(by: .seconds(120))
        while !reader.hasConnected && !reader.hasFailed && reader.terminalProgress == nil && ContinuousClock.now < deadline {
            guard try agent.poll() == nil, try gateway.poll() == nil else { throw RootJourneyFailure.childExit }
            Thread.sleep(forTimeInterval: 0.025)
        }
        guard reader.hasConnected, !reader.hasFailed, reader.terminalProgress == nil else { throw RootJourneyFailure.connection }
        try waitForFixedProgress(descriptor: gatewayFD, code: "tunnel-established", lifetime: .seconds(15))
        let launches = environment.processes.launched
        guard launches.count == 1, let launch = launches.first,
              let process = environment.processes.inspect(launch.pid),
              process.realUID == launch.uid, process.effectiveUID == launch.uid,
              process.executablePath == launch.path else { throw RootJourneyFailure.runnerIdentity }
        try RunnerVerifier.installed().verifyRunningProcess(launch.pid)
        let interfaceNames = resources.interfaceNames
        guard interfaceNames.count == 1, interfaceNames.allSatisfy({ if_nametoindex($0) != 0 }) else {
            throw RootJourneyFailure.connection
        }
        try KernelInterfaceSnapshot.read(interfaceNames[0]).requireHostAddresses(
            [IPAddressLiteral(rawValue: "192.0.2.10")!], mtu: 1400)
        let outcome = try agent.stop()
        guard outcome == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw RootJourneyFailure.childExit }
        try reader.finish()
        guard reader.terminalProgress == .disconnected else { throw RootJourneyFailure.engineTeardown }
        let teardownDeadline = ContinuousClock.now.advanced(by: .seconds(15))
        while (helper.engineSupervisor.hasActiveEngines || !environment.processes.isClean) && ContinuousClock.now < teardownDeadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        guard !helper.engineSupervisor.hasActiveEngines, environment.processes.isClean,
              try POSIXEngineProcesses().processes(ownedBy: launch.uid).isEmpty,
              interfaceNames.allSatisfy({ if_nametoindex($0) == 0 }) else { throw RootJourneyFailure.engineTeardown }
        try stopFixture()
        try cleanup()
        reader.invalidate()
        report(certificate ? "synthetic-certificate" : "synthetic-password", "pass", "real-auth-drop-tunnel-kernel-identity-clean-disconnect")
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
#endif
