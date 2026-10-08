#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import Security
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

func networkSpikePrint(_ record: NetworkSpikeRecord) throws {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    guard writeLaneReport(try encoder.encode(record) + Data([10]), to: STDOUT_FILENO) == .written else { throw RootNetworkSpikeFailure.worker }
}

private func networkSpikeSource() throws -> String {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.executableUnsafe }
    return String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

private func networkSpikeRecovery(source: String, nonce: NetworkSpikeNonce) {
    // Source has already passed fixed root-staged executable validation.
    print("Recovery for this case (after the lane exits):")
    print("sudo \"\(source)\" --network-spike-cleanup \(nonce.label.dropFirst())")
    print("sudo \"\(source)\" --network-spike-verify \(nonce.label.dropFirst())")
    print("Cleanup removes only manifest entries whose identities still verify; it preserves and reports uncertain entries. Live tunnel descriptors are preserved. Whole-process-group termination requires this guarded recovery. For a case verify, keep networking in its pre-case online/offline phase. After recovering affected cases, restore physical networking and run the overall online verify command.")
    fflush(stdout)
}

private func spikePrompt(_ text: String, cancellation: LaneCancellation) throws -> Bool {
    guard isatty(STDIN_FILENO) == 1 else { throw GuardFailure.invokingIdentity }
    print(text); fflush(stdout)
    var bytes: [UInt8] = []
    while bytes.count < 16 {
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        var input = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
        let ready = poll(&input, 1, 100)
        if ready < 0 && errno == EINTR { continue }
        guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
        if ready == 0 { continue }
        var byte: UInt8 = 0
        guard Darwin.read(STDIN_FILENO, &byte, 1) == 1 else { throw RootNetworkSpikeFailure.worker }
        if byte == 10 { return bytes == Array("r".utf8) }
        bytes.append(byte)
    }
    throw RootNetworkSpikeFailure.worker
}

private func noSpikeEntitlements(_ source: String) throws {
    var code: SecStaticCode?, info: CFDictionary?
    guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: source) as CFURL, [], &code) == errSecSuccess,
          let code, SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess,
          SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let fields = info as? [String: Any] else { throw GuardFailure.executableUnsafe }
    if let values = fields[kSecCodeInfoEntitlementsDict as String] as? NSDictionary, values.count != 0 { throw GuardFailure.executableUnsafe }
    if fields[kSecCodeInfoEntitlementsDict as String] == nil,
       let blob = fields[kSecCodeInfoEntitlements as String] as? Data, !blob.isEmpty { throw GuardFailure.executableUnsafe }
}

func runRootNetworkSpike(invoking: InvokingIdentity, runner: URL, cancellation: LaneCancellation) throws {
    let invocation = try RootLaneLock()
    defer { withExtendedLifetime(invocation) {} }
    try RootPreflight.check()
    let source = try networkSpikeSource()
    try noSpikeEntitlements(source)
    let wholeNonce = try networkSpikeNonce(), build = try RootNetworkSpikeRead.build()
    let wholeBaseline = try RootNetworkSpikeBaseline.capture(nonce: wholeNonce)
    let wholeFile = try RootNetworkSpikeManifestFile(nonce: wholeNonce, create: true)
    try wholeFile.save(.init(nonce: wholeNonce, baseline: wholeBaseline))
    print("Overall online baseline verification, after all affected case recoveries and restoring physical networking:")
    print("sudo \"\(source)\" --network-spike-verify \(wholeNonce.label.dropFirst())")
    fflush(stdout)
    print("Network measurement spike: online API windows are capped at 60 seconds each; retries are separate windows. No cache flush occurs. Default-DNS windows are capped at five seconds per API. Keep other VPN clients disconnected.")
    print("The staged binaries remain available for recovery and verification. After verification, remove only the exact printed bin directory with the cleanup command supplied at handoff.")
    func skipped(_ cases: [NetworkSpikeCase]) throws {
        for caseID in cases {
            for method in NetworkSpikePlan.methods(for: caseID) {
                try networkSpikePrint(.init(caseID: caseID, method: method, confidence: .measured, disposition: .notRun,
                    observation: .userSkipped, macOSBuild: build, elapsedMilliseconds: 0, capture: .init()))
            }
        }
    }
    func run(_ cases: [NetworkSpikeCase]) throws {
        for caseID in cases {
            if cancellation.isRequested { throw RootRunFailure.interrupted }
            if caseID == .helperKill {
                try rootNetworkSpikeHelperKill(invoking: invoking, source: source, runner: runner, cancellation: cancellation, invocation: invocation)
                continue
            }
            for method in NetworkSpikePlan.methods(for: caseID) {
                if cancellation.isRequested { throw RootRunFailure.interrupted }
                let nonce = try networkSpikeNonce()
                networkSpikeRecovery(source: source, nonce: nonce)
                let supervisor = try RootNetworkSpikeSupervisor(nonce: nonce, source: source, invocation: invocation)
                let adapter = try RootNetworkSpikeCleanupAdapter(nonce: nonce)
                func cleanup() throws {
                    let results = try supervisor.cleanup(observe: adapter.observe, remove: adapter.remove)
                    guard results.allSatisfy({ $0.outcome == .removed || $0.outcome == .alreadyAbsent }) else { throw RootNetworkSpikeFailure.cleanup }
                    try supervisor.verifyRestored()
                }
                do {
                    try supervisor.verifyBaseline()
                    try supervisor.run(.init(caseID: caseID, method: method, uid: invoking.uid, gid: invoking.gid), cancellation: cancellation, report: networkSpikePrint)
                    try cleanup()
                    guard supervisor.departedCleanly else { throw RootNetworkSpikeFailure.worker }
                } catch {
                    let failure = error
                    try cleanup()
                    throw failure
                }
            }
        }
    }
    try run(NetworkSpikePlan.online)
    let offline = try spikePrompt("Offline phase: disable all physical networking yourself before choosing r. Enter r then Return to run (up to eight 60-second lookup windows), or s then Return to skip. The lane will not change physical interfaces.", cancellation: cancellation)
    if offline {
        guard try RootNetworkSpikeBaseline.physicalInterfaceNames().isEmpty else { throw RootNetworkSpikeFailure.baseline }
        do { try run(NetworkSpikePlan.offline) }
        catch {
            print("Offline phase stopped. Recover and verify affected cases in the offline phase, then restore physical networking and run the overall online verify command."); throw error
        }
        guard try spikePrompt("Offline cases finished and their owned state was cleaned. Restore physical networking now. Enter r then Return only after restoration; any other answer stops the session.", cancellation: cancellation) else { throw RootRunFailure.interrupted }
        try networkSpikeAwaitBaseline(nonce: wholeNonce, expected: wholeBaseline)
    } else { try skipped(NetworkSpikePlan.offline) }
    for candidate in NetworkSpikePlan.defaults {
        let runCandidate = try spikePrompt("Default-DNS candidate \(candidate.rawValue): this temporarily offers an owned resolver for unrelated names. Up to four five-second API windows plus publication/cleanup time (about 30 seconds). Enter r then Return to run, or s then Return to skip.", cancellation: cancellation)
        if runCandidate { try run([candidate]) } else { try skipped([candidate]) }
    }
    try networkSpikePrint(.init(caseID: .overridePrimary, method: .sourceInspection, confidence: .inferred, disposition: .notRun,
        observation: .constraintDisqualification, macOSBuild: build, elapsedMilliseconds: 0, capture: .init()))
    try networkSpikeAwaitBaseline(nonce: wholeNonce, expected: wholeBaseline)
    report("network-spike", "pass", "owned-state-and-resolver-baseline-restored")
}

private func networkSpikeAwaitBaseline(nonce: NetworkSpikeNonce, expected: NetworkSpikeBaseline) throws {
    for _ in 0..<80 {
        if try RootNetworkSpikeBaseline.capture(nonce: nonce) == expected { return }
        Thread.sleep(forTimeInterval: 0.1)
    }
    throw RootNetworkSpikeFailure.baseline
}

func networkSpikeRecoveryCommand(nonce: NetworkSpikeNonce, cleanup: Bool) throws {
    let lock = try RootLaneLock()
    defer { withExtendedLifetime(lock) {} }
    // All known lane children have the fixed staged executable name. Refuse
    // recovery while another root lane could still finish a granted mutation.
    let processes = POSIXEngineProcesses()
    for pid in try processes.processes(ownedBy: 0) where pid != getpid() {
        guard let process = processes.inspect(pid) else { throw RootNetworkSpikeFailure.worker }
        if process.executablePath.map({ URL(fileURLWithPath: $0).lastPathComponent == "ZeoVPNPrivilegedLane" }) == true {
            throw RootPreflightFailure.laneBusy
        }
    }
    let file = try RootNetworkSpikeManifestFile(nonce: nonce, create: false)
    var ledger = NetworkSpikeMutationLedger(try file.load())
    let adapter = try RootNetworkSpikeCleanupAdapter(nonce: nonce)
    if cleanup {
        let results = ledger.cleanup(observe: adapter.observe, remove: adapter.remove, save: file.save)
        for result in results { print("cleanup sequence=\(result.sequence) outcome=\(result.outcome.rawValue)") }
        guard results.allSatisfy({ $0.outcome == .removed || $0.outcome == .alreadyAbsent }) else { throw RootNetworkSpikeFailure.cleanup }
    }
    try networkSpikeAwaitBaseline(nonce: nonce, expected: ledger.manifest.baseline)
    guard NetworkSpikeCleanup.orderedEntries(ledger.manifest).allSatisfy({ adapter.observe($0.resource) == .absent }) else { throw RootNetworkSpikeFailure.cleanup }
    report("network-spike-verify", "pass", "manifest-resources-absent-and-baseline-restored")
}

private func rootNetworkSpikeHelperKill(invoking: InvokingIdentity, source: String, runner: URL, cancellation: LaneCancellation, invocation: RootLaneLock) throws {
    defer { withExtendedLifetime(invocation) {} }
    let nonce = try networkSpikeNonce(), build = try RootNetworkSpikeRead.build()
    networkSpikeRecovery(source: source, nonce: nonce)
    let baseline = try RootNetworkSpikeBaseline.capture(nonce: nonce)
    let file = try RootNetworkSpikeManifestFile(nonce: nonce, create: true)
    var ledger = NetworkSpikeMutationLedger(try .init(nonce: nonce, baseline: baseline)); try file.save(ledger.manifest)
    let owner = try RootResources()
    var routes: [NetworkSpikeRouteIdentity] = []
    let adapter = try RootNetworkSpikeCleanupAdapter(nonce: nonce)
    func cleanup() throws {
        let results = ledger.cleanup(observe: adapter.observe, remove: adapter.remove, save: file.save)
        guard results.allSatisfy({ $0.outcome == .removed || $0.outcome == .alreadyAbsent }) else { throw RootNetworkSpikeFailure.cleanup }
        try networkSpikeAwaitBaseline(nonce: nonce, expected: baseline)
    }
    do {
        try rootHelperKillCase(invoking: invoking, source: source, runner: runner, owner: owner, cancellation: cancellation,
            networkBeforeKill: { snapshot, connection in
                let interface = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: UInt16(snapshot.t), index: if_nametoindex(snapshot.interface))
                guard interface.index != 0 else { throw RootNetworkSpikeFailure.worker }
                // The existing driver journal and attested snapshot establish
                // ownership. Save the address configuration intent first.
                let sequence = try ledger.prepare(.interface(interface), save: file.save)
                try ledger.applied(sequence: sequence, resource: .interface(interface), save: file.save)
                try ledger.authorizeInterfaceConfiguration(sequence: sequence, resource: .interface(interface), save: file.save)
                let configured = try connection.networkSpikeAddresses()
                guard configured.identity == snapshot.identity, configured.t == snapshot.t,
                      if_nametoindex(snapshot.interface) == interface.index else { throw RootNetworkSpikeFailure.worker }
                for prefix in [NetworkSpikeRoutePrefix.firstServer, .firstNetwork, .ipv6Server, .ipv6Network] {
                    let route = try NetworkSpikeRouteIdentity(prefix: prefix, interface: interface)
                    guard RootNetworkSpikeRoutes.observe(route) == .absent else { throw RootNetworkSpikeFailure.baseline }
                    let sequence = try ledger.prepare(.route(route), save: file.save)
                    guard zeovpn_lane_spike_route_write(interface.name, interface.index, prefix.nativeID, 1) == 0,
                          RootNetworkSpikeRoutes.observe(route) == .matches else { throw RootNetworkSpikeFailure.worker }
                    try ledger.applied(sequence: sequence, resource: .route(route), save: file.save)
                    routes.append(route)
                }
            }, networkAfterKill: { _ in
                for route in routes {
                    try networkSpikePrint(.init(caseID: .helperKill, method: .helperKill, confidence: .measured,
                        disposition: [.changed, .unavailable].contains(RootNetworkSpikeRoutes.observe(route)) ? .inconclusive : .observed,
                        observation: RootNetworkSpikeRoutes.observe(route) == .absent ? .routePurged : RootNetworkSpikeRoutes.observe(route) == .matches ? .routeRemained : .routeObservationUnavailable,
                        macOSBuild: build, elapsedMilliseconds: 0, capture: .init(),
                        variant: route.prefix == .ipv6Server ? .ipv6Host : route.prefix == .ipv6Network ? .ipv6Network : route.prefix == .firstServer ? .ipv4Host : .ipv4Network))
                }
            })
        try cleanup()
    } catch {
        let failure = error; try cleanup(); throw failure
    }
}
#endif
