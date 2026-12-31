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

final class RootLiveKernelChecks: @unchecked Sendable {
    private let lock = NSLock()
    private var up: Set<String> = []
    var observedInterfaces: Set<String> { lock.withLock { up } }
    func observe(_ body: Data) throws {
        let response = try WireEnvelopeCodec.decodeResponseFrame(body)
        guard response.operation == .engineStatus, case .success(let result) = response.body else { return }
        let status = try ResultPayloadDecoders.decodeEngineStatus(result, routeSlice: true)
        guard status.engineState == .up, let name = status.interfaceName, let metadata = status.metadata else { return }
        let expected = [metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 }
        try KernelInterfaceSnapshot.read(name.rawValue).requireHostAddresses(expected, mtu: Int32(metadata.mtu))
        lock.withLock { _ = up.insert(name.rawValue) }
    }
}

struct SanitizedLiveReport: Encodable {
    let caseID: String
    let date: String
    let macOS: String
    let profiles: [LiveSlotReport]
    let autofillEvidence = "behavioural-no-unfilled-login-form-not-field-hit-counts"
    let cookieGrammarEvidence = "accepted-by-engine-start-request-decoder"
}

func rootLiveCase(config: String, slots: [String], invoking: InvokingIdentity, source: String,
                  runner: URL, cancellation: LaneCancellation) throws {
    let caseID = slots.count == 2 ? "live-two-tunnels" : "live-slot-" + slots.joined()
    guard config.hasPrefix("/"), !config.contains("\0"), config.utf8.count <= 4096 else { throw LiveConfigurationFailure.location }
    try RootPreflight.check()
    guard let pins = RunnerIdentityRegistry.installed, let arm = pins.codeDirectoryHashes[.arm64],
          let x86 = pins.codeDirectoryHashes[.x86_64] else { throw RootJourneyFailure.runnerIdentity }
    let resources = try RootResources()
    let files = try RootLaneFiles(identity: invoking)
    let runtime = RootRuntimeEnvironment(runner: runner, files: files, resources: resources)
    var coordinator: LeaseCoordinator?
    var relay: RootAgentRelay?
    func record(_ reports: [LiveSlotReport]) throws {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let value = SanitizedLiveReport(caseID: caseID, date: ISO8601DateFormatter().string(from: Date()),
            macOS: "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)", profiles: reports)
        _ = writeLaneReport(try JSONEncoder().encode(value) + Data([10]), to: STDOUT_FILENO)
    }
    func cleanup() throws {
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: {
            !(coordinator?.engineSupervisor.hasActiveEngines ?? false) && runtime.processes.isClean && (relay?.hasEnded ?? true)
        }, sweep: { uid in coordinator?.engineSupervisor.sweep(uid: uid, gid: uid) ?? false })
    }
    do {
        try RootPreflight.check()
        let helper = LeaseCoordinator(root: files.storePath, expectedOwnerUID: 0, random: SystemCapabilityRandomSource(),
            fileSystem: POSIXLeaseFileSystem(), engineEnvironment: runtime.environment)
        coordinator = helper
        guard helper.currentHealth().mode == .active else { throw RootJourneyFailure.connection }
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        var transferred = false
        defer { if pair[1] >= 0 { Darwin.close(pair[1]) }; if !transferred { Darwin.close(pair[0]) } }
        try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 30) }
        let pid = source.withCString { zeovpn_lane_spawn_desktop_live_agent($0, invoking.uid, invoking.gid, pair[1]) }
        guard pid > 0 else { throw LaneMessageError.ioFailure }
        let child = LaneChild(pid: pid)
        do { try resources.record(child, uid: nil) }
        catch { _ = try? child.killAndReap(); throw error }
        resources.record(descriptor: pair[0]); transferred = true
        Darwin.close(pair[1]); pair[1] = -1
        try waitForAgentReady(descriptor: pair[0], lifetime: .seconds(30))
        let checks = RootLiveKernelChecks()
        let reader = RootAgentRelay(descriptor: pair[0], router: HelperServiceFactory.makeRouter(sharing: helper),
            live: true, observeReply: { try checks.observe($0) })
        relay = reader; reader.start(lifetime: .seconds(1800))
        let setup = LiveAgentSetup(directory: files.desktopPath, config: config, runner: runner.path, arm64: arm.hex, x86: x86.hex,
            slots: slots.joined())
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(setup)).write(to: pair[0])
        let deadline = ContinuousClock.now.advanced(by: .seconds(1500))
        while !reader.hasConnected && !reader.hasFailed && reader.terminalProgress == nil && ContinuousClock.now < deadline {
            if cancellation.isRequested { throw RootRunFailure.interrupted }
            if let exit = try child.poll(), exit.exitStatus != 0 { throw RootJourneyFailure.childExit }
            Thread.sleep(forTimeInterval: 0.025)
        }
        guard reader.hasConnected, !reader.hasFailed, checks.observedInterfaces.count == slots.count else {
            throw journeyFailure("live-connect", reader)
        }
        let launches = runtime.processes.launched
        guard launches.count == slots.count, Set(launches.map(\.uid)).count == slots.count else { throw RootJourneyFailure.runnerIdentity }
        for launch in launches {
            guard let process = runtime.processes.inspect(launch.pid), process.realUID == launch.uid,
                  process.effectiveUID == launch.uid, process.executablePath == launch.path else { throw RootJourneyFailure.runnerIdentity }
            try RunnerVerifier.installed().verifyRunningProcess(launch.pid)
            try verifyRootStagedGeneration(launch.path, root: files.path)
        }
        guard launches.filter({ $0.identityFile != nil }).count == (slots.contains("B") ? 1 : 0) else { throw RootJourneyFailure.runnerIdentity }
        for launch in launches where launch.identityFile != nil {
            guard let file = launch.identityFile, file.uid == launch.uid, file.gid == launch.uid, file.mode == 0o400 else {
                throw RootJourneyFailure.runnerIdentity
            }
        }
        let outcome = try child.stop()
        guard outcome == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw RootJourneyFailure.childExit }
        try reader.finish()
        let reports = reader.reports
        guard reader.terminalProgress == .disconnected, reports.count == slots.count,
              reports.allSatisfy({ $0.connected && $0.cookieGrammar && $0.cookieLength != nil && $0.failure == nil }) else { throw RootJourneyFailure.connection }
        let teardown = ContinuousClock.now.advanced(by: .seconds(15))
        while (helper.engineSupervisor.hasActiveEngines || !runtime.processes.isClean) && ContinuousClock.now < teardown { Thread.sleep(forTimeInterval: 0.01) }
        guard !helper.engineSupervisor.hasActiveEngines, runtime.processes.isClean,
              resources.interfaceNames.allSatisfy({ if_nametoindex($0) == 0 }),
              launches.allSatisfy({ (try? POSIXEngineProcesses().processes(ownedBy: $0.uid).isEmpty) == true }) else { throw RootJourneyFailure.engineTeardown }
        try record(reports)
        try cleanup()
        reader.invalidate()
        guard reports.allSatisfy(\.autofillBehaviourExpected) else {
            report("live-autofill", "fail", "unexpected-unfilled-login-form"); throw RootJourneyFailure.connection
        }
        report(caseID, "pass", slots.count == 2 ? "concurrent-kernel-runners-host-mtu-cookie-grammar-and-clean-teardown"
            : "kernel-runner-host-mtu-cookie-grammar-and-clean-teardown")
    } catch {
        let failure = error
        do { try cleanup() }
        catch { report("live-cleanup", "fail", "owned-resource-cleanup-incomplete"); throw error }
        if let reports = relay?.reports, !reports.isEmpty { try record(reports) }
        throw failure
    }
}
#endif
