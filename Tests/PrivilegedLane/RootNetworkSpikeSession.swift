#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import Security
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

private func printNetworkSpikeValue<T: Encodable>(_ record: T) throws {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    guard writeLaneReport(try encoder.encode(record) + Data([10]), to: STDOUT_FILENO) == .written else { throw RootNetworkSpikeFailure.worker }
}

func networkSpikePrint(_ record: NetworkSpikeRecord) throws { try printNetworkSpikeValue(record) }
func networkSpikePrint(_ record: NetworkSpikeSessionRecord) throws { try printNetworkSpikeValue(record) }
func networkSpikePrint(_ record: NetworkSpikeBatchSelectionRecord) throws { try printNetworkSpikeValue(record) }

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

private func spikeChoice(_ text: String, cancellation: LaneCancellation) throws -> String {
    guard isatty(STDIN_FILENO) == 1 else { throw GuardFailure.invokingIdentity }
    print(text); fflush(stdout)
    var bytes: [UInt8] = []
    while bytes.count < 16 {
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        let ready = zeovpn_lane_wait_readable(STDIN_FILENO, 100)
        if ready < 0 && errno == EINTR { continue }
        guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
        if ready == 0 { continue }
        var byte: UInt8 = 0
        guard Darwin.read(STDIN_FILENO, &byte, 1) == 1 else { throw RootNetworkSpikeFailure.worker }
        if byte == 10 { return String(decoding: bytes, as: UTF8.self) }
        bytes.append(byte)
    }
    throw RootNetworkSpikeFailure.worker
}

private func spikePrompt(_ text: String, cancellation: LaneCancellation) throws -> Bool {
    try spikeChoice(text, cancellation: cancellation) == "r"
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

func runRootNetworkSpike(invoking: InvokingIdentity, runner: URL, cancellation: LaneCancellation, selection: NetworkSpikeBatchSelection) throws -> Bool {
    try networkSpikePrint(selection.record)
    let invocation = try RootLaneLock()
    defer { withExtendedLifetime(invocation) {} }
    try RootPreflight.check()
    let source = try networkSpikeSource()
    try noSpikeEntitlements(source)
    let wholeNonce = try networkSpikeNonce(), build = try RootNetworkSpikeRead.build()
    var runNonces = [wholeNonce]
    var resolverBaselineChanged = false
    let wholeBaseline = try RootNetworkSpikeBaseline.capture(nonce: wholeNonce)
    let wholeFile = try RootNetworkSpikeManifestFile(nonce: wholeNonce, create: true)
    try wholeFile.save(.init(nonce: wholeNonce, baseline: wholeBaseline))
    print("Overall online baseline verification, after all affected case recoveries and restoring physical networking:")
    print("sudo \"\(source)\" --network-spike-verify \(wholeNonce.label.dropFirst())")
    fflush(stdout)
    print("Network measurement spike: online API windows are capped at 60 seconds each; retries are separate windows. No cache flush occurs. Default-DNS windows are capped at five seconds per API. Keep other VPN clients disconnected.")
    print("The staged binaries remain available for recovery and verification. After verification, remove only the exact printed bin directory with the cleanup command supplied at handoff.")
    func emit(_ record: NetworkSpikeRecord) throws {
        try networkSpikePrint(.init(caseID: record.caseID, method: record.method, confidence: record.confidence,
            disposition: record.disposition, observation: record.observation, macOSBuild: record.macOSBuild,
            elapsedMilliseconds: record.elapsedMilliseconds, capture: record.capture, fixture: record.fixture,
            lookup: record.lookup, variant: record.variant, resolverBaselineChanged: resolverBaselineChanged))
    }
    func skipped(_ cases: [NetworkSpikeCase]) throws {
        for caseID in cases {
            for method in NetworkSpikePlan.methods(for: caseID) {
                try emit(.init(caseID: caseID, method: method, confidence: .measured, disposition: .notRun,
                    observation: .userSkipped, macOSBuild: build, elapsedMilliseconds: 0, capture: .init()))
            }
        }
    }
    func run(_ cases: [NetworkSpikeCase]) throws {
        for caseID in cases {
            if cancellation.isRequested { throw RootRunFailure.interrupted }
            if caseID == .helperKill {
                runNonces.append(try rootNetworkSpikeHelperKill(invoking: invoking, source: source, runner: runner, cancellation: cancellation, invocation: invocation))
                continue
            }
            for method in NetworkSpikePlan.methods(for: caseID) {
                if cancellation.isRequested { throw RootRunFailure.interrupted }
                let nonce = try networkSpikeNonce()
                runNonces.append(nonce)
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
                    try supervisor.run(.init(caseID: caseID, method: method, uid: invoking.uid, gid: invoking.gid), cancellation: cancellation, report: emit)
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
    guard try spikePrompt("Plain-DNS preflight: disable Private Relay and encrypted-DNS profiles, and disconnect other point-to-point/VPN egress. These transports are outside the port-53 capture. Enter r then Return only after checking, or s then Return to stop.", cancellation: cancellation) else { throw RootRunFailure.interrupted }
    try run(selection.online)
    let offline = try !selection.offline.isEmpty && spikePrompt("Offline phase: disable all physical networking yourself before choosing r. Enter r then Return to run (up to eight 60-second lookup windows), or s then Return to skip. The lane will not change physical interfaces.", cancellation: cancellation)
    func baselineDifference() throws -> NetworkSpikeBaselineDifference {
        let current = try RootNetworkSpikeBaseline.capture(nonce: wholeNonce)
        guard current.markedRoutes == wholeBaseline.markedRoutes, current.defaultRoutes == wholeBaseline.defaultRoutes,
              current.primaryIdentity == wholeBaseline.primaryIdentity, current.physicalInterfaces == wholeBaseline.physicalInterfaces,
              current.ownedStoreKeyCount == 0 else { return .protectedStateChanged }
        for nonce in runNonces {
            let file = try RootNetworkSpikeManifestFile(nonce: nonce, create: false)
            let adapter = try RootNetworkSpikeCleanupAdapter(nonce: nonce)
            let manifest = try file.load()
            guard try RootNetworkSpikeBaseline.capture(nonce: nonce).ownedStoreKeyCount == 0 else {
                networkSpikeRecovery(source: source, nonce: nonce); return .protectedStateChanged
            }
            for entry in manifest.entries {
                let state = adapter.observe(entry.resource)
                if !NetworkSpikeInterpretation.ownedStateAbsent([state]) {
                    networkSpikeRecovery(source: source, nonce: nonce); return .protectedStateChanged
                }
            }
            let text = try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"])
            // A lingering nonce resolver after key removal is still
            // spike state, not evidence of a foreign-only difference.
            let interfaces = Set(manifest.entries.compactMap { entry -> String? in
                if case .interface(let identity) = entry.resource, identity.kind == .tunnel { return identity.name }
                return nil
            })
            if NetworkSpikeResolverSnapshot(text).containsSpikeState(nonces: [nonce], interfaces: interfaces) {
                networkSpikeRecovery(source: source, nonce: nonce); return .protectedStateChanged
            }
        }
        return NetworkSpikeInterpretation.baselineDifference(current: current, expected: wholeBaseline,
            ownedStateAbsent: true, nonceResolverAbsent: true)
    }
    func restorationDifference() throws -> NetworkSpikeBaselineDifference {
        try NetworkSpikeInterpretation.baselineAfterSettle(
            wait: { try networkSpikeAwaitBaseline(nonce: wholeNonce, expected: wholeBaseline) },
            classify: baselineDifference)
    }
    var skipRemaining = false
    if offline {
        guard try RootNetworkSpikeBaseline.physicalInterfaceNames().isEmpty else { throw RootNetworkSpikeFailure.baseline }
        do { try run(selection.offline) }
        catch {
            print("Offline phase stopped. Recover and verify affected cases in the offline phase, then restore physical networking and run the overall online verify command."); throw error
        }
        guard try spikePrompt("Offline cases finished and their owned state was cleaned. Restore physical networking now. Enter r then Return only after restoration; any other answer stops the session.", cancellation: cancellation) else { throw RootRunFailure.interrupted }
        switch try restorationDifference() {
        case .unchanged: break
        case .protectedStateChanged:
            networkSpikeRecovery(source: source, nonce: wholeNonce); throw RootNetworkSpikeFailure.baseline
        case .foreignResolverOnly:
            resolverBaselineChanged = true
            try networkSpikePrint(NetworkSpikeSessionRecord(macOSBuild: build))
            let retry = try spikeChoice("Only foreign resolver configuration differs; spike keys/routes are absent. Enter r then Return to retry restoration once and continue with flagged results if only this difference persists, or s then Return to skip remaining cases. Any other answer stops. Full restoration will still be reported incomplete if the difference remains.", cancellation: cancellation)
            if retry == "s" { skipRemaining = true }
            else if retry == "r" {
                if try restorationDifference() == .protectedStateChanged {
                    networkSpikeRecovery(source: source, nonce: wholeNonce); throw RootNetworkSpikeFailure.baseline
                }
            } else { throw RootRunFailure.interrupted }
        }
    } else { try skipped(selection.offline) }
    for candidate in selection.defaults {
        if skipRemaining { try skipped([candidate]); continue }
        let runCandidate = try spikePrompt("Default-DNS candidate \(candidate.rawValue): this temporarily offers an owned resolver for unrelated names. Up to four five-second API windows plus publication/cleanup time (about 30 seconds). Enter r then Return to run, or s then Return to skip.", cancellation: cancellation)
        if runCandidate { try run([candidate]) } else { try skipped([candidate]) }
    }
    if selection.reportsOverridePrimary {
        try emit(.init(caseID: .overridePrimary, method: .sourceInspection, confidence: .inferred, disposition: .notRun,
            observation: .constraintDisqualification, macOSBuild: build, elapsedMilliseconds: 0, capture: .init()))
    }
    let difference = try restorationDifference()
    let restored = difference == .unchanged
    switch difference {
    case .unchanged: break
    case .protectedStateChanged:
        networkSpikeRecovery(source: source, nonce: wholeNonce); throw RootNetworkSpikeFailure.baseline
    case .foreignResolverOnly:
        if !resolverBaselineChanged { try networkSpikePrint(NetworkSpikeSessionRecord(macOSBuild: build)) }
        resolverBaselineChanged = true
    }
    report("network-spike", restored ? "pass" : "inconclusive", restored ? "owned-state-and-resolver-baseline-restored" : "foreign-resolver-baseline-changed-owned-state-restored")
    if restored {
        let directories = runNonces.map { RootLanePaths.directory + "/network." + $0.label }
        let files = directories.map { "\"" + $0 + "/manifest.json\"" }.joined(separator: " ")
        let folders = directories.map { "\"" + $0 + "\"" }.joined(separator: " ")
        print("After verification, optional removal of only this run's private manifests:")
        print("sudo /bin/rm " + files + " && sudo /bin/rmdir " + folders)
    }
    return restored
}

private func networkSpikeAwaitBaseline(nonce: NetworkSpikeNonce, expected: NetworkSpikeBaseline) throws -> NetworkSpikeBaselineWaitOutcome {
    let deadline = ContinuousClock.now.advanced(by: .seconds(30))
    repeat {
        if try RootNetworkSpikeBaseline.capture(nonce: nonce) == expected { return .restored }
        Thread.sleep(forTimeInterval: 0.1)
    } while ContinuousClock.now < deadline
    return .settleExpired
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
    guard try networkSpikeAwaitBaseline(nonce: nonce, expected: ledger.manifest.baseline) == .restored else {
        throw RootNetworkSpikeFailure.baseline
    }
    guard NetworkSpikeCleanup.orderedEntries(ledger.manifest).allSatisfy({ adapter.observe($0.resource) == .absent }) else { throw RootNetworkSpikeFailure.cleanup }
    report("network-spike-verify", "pass", "manifest-resources-absent-and-baseline-restored")
}

private func rootNetworkSpikeHelperKill(invoking: InvokingIdentity, source: String, runner: URL, cancellation: LaneCancellation, invocation: RootLaneLock) throws -> NetworkSpikeNonce {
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
        guard try networkSpikeAwaitBaseline(nonce: nonce, expected: baseline) == .restored else {
            throw RootNetworkSpikeFailure.baseline
        }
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
                    let state = RootNetworkSpikeRoutes.observe(route)
                    try networkSpikePrint(.init(caseID: .helperKill, method: .helperKill, confidence: .measured,
                        disposition: [.changed, .unavailable].contains(state) ? .inconclusive : .observed,
                        observation: state == .absent ? .routePurged : state == .matches ? .routeRemained : .routeObservationUnavailable,
                        macOSBuild: build, elapsedMilliseconds: 0, capture: .init(),
                        variant: route.prefix == .ipv6Server ? .ipv6Host : route.prefix == .ipv6Network ? .ipv6Network : route.prefix == .firstServer ? .ipv4Host : .ipv4Network))
                }
            })
        try cleanup()
    } catch {
        let failure = error; try cleanup(); throw failure
    }
    return nonce
}
#endif
