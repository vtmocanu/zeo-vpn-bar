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
private let networkSpikeProgressLock = NSLock()

func networkSpikeProgress(_ event: NetworkSpikeProgress, caseID: NetworkSpikeCase? = nil, method: NetworkSpikeMethod? = nil, to descriptor: Int32 = STDOUT_FILENO) {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    guard let encoded = try? encoder.encode(NetworkSpikeProgressRecord(event, caseID: caseID, method: method)),
          encoded.count < 512 else { return }
    let bytes = encoded + Data([10])
    // Parent progress calls are serial; lane children use private or null stdio.
    // The temporary flags apply to every alias, not just this descriptor.
    networkSpikeProgressLock.lock()
    defer { networkSpikeProgressLock.unlock() }
    var info = stat()
    guard fstat(descriptor, &info) == 0,
          info.st_mode & S_IFMT == S_IFIFO || info.st_mode & S_IFMT == S_IFSOCK || isatty(descriptor) == 1 else { return }
    let flags = fcntl(descriptor, F_GETFL)
    guard flags >= 0 else { return }
    if flags & O_NONBLOCK == 0 {
        guard fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0 else { return }
    }
    defer { if flags & O_NONBLOCK == 0 { _ = fcntl(descriptor, F_SETFL, flags) } }
    // One bounded-size attempt: drop on backpressure, interruption or short write.
    bytes.withUnsafeBytes { body in _ = Darwin.write(descriptor, body.baseAddress!, body.count) }
}

func networkSpikeProgressControl() throws {
    func require(_ value: Bool, _ reason: String) throws {
        guard value else {
            report("network-spike-progress-control", "fail", reason)
            throw RootNetworkSpikeFailure.worker
        }
    }
    var descriptors: [Int32] = [-1, -1]
    guard pipe(&descriptors) == 0 else { throw RootNetworkSpikeFailure.worker }
    defer { descriptors.forEach { if $0 >= 0 { Darwin.close($0) } } }
    let initialFlags = fcntl(descriptors[1], F_GETFL)
    try require(initialFlags >= 0 && initialFlags & O_NONBLOCK == 0, "initial-pipe-flags-invalid")
    try require(fcntl(descriptors[1], F_SETFL, initialFlags | O_NONBLOCK) == 0, "pipe-fill-nonblocking-setup-failed")
    let filler = [UInt8](repeating: 120, count: 512)
    var filled = false
    for _ in 0..<8192 {
        let count = filler.withUnsafeBytes { Darwin.write(descriptors[1], $0.baseAddress!, $0.count) }
        if count < 0 && errno == EAGAIN { filled = true; break }
        try require(count > 0, "pipe-fill-write-failed")
    }
    try require(filled, "pipe-fill-did-not-reach-backpressure")
    try require(fcntl(descriptors[1], F_SETFL, initialFlags) == 0, "pipe-fill-flag-restore-failed")
    let flags = fcntl(descriptors[1], F_GETFL)
    try require(flags >= 0 && flags & O_NONBLOCK == 0, "filled-pipe-not-blocking")
    let alias = dup(descriptors[1])
    guard alias >= 0 else { throw RootNetworkSpikeFailure.worker }
    defer { Darwin.close(alias) }
    let before = fcntl(descriptors[1], F_GETFL)
    if before != flags { print("progress-control originalFlags=\(flags) filledFlags=\(before)"); fflush(stdout) }
    try require(before == flags, "pipe-fill-restoration-did-not-preserve-flags")
    networkSpikeProgress(.cleanupStart, to: descriptors[1])
    var continued = false
    NetworkSpikeProgress.afterSuccess({ continued = true }, completed: { _ in
        networkSpikeProgress(.cleanupComplete, to: descriptors[1])
    })
    try require(continued, "cleanup-did-not-continue")
    let after = fcntl(descriptors[1], F_GETFL)
    if after != flags { print("progress-control originalFlags=\(flags) observedFlags=\(after)"); fflush(stdout) }
    try require(after == flags, "progress-did-not-restore-flags")
    try require(fcntl(alias, F_GETFL) == flags, "progress-alias-flags-not-restored")
    // Keep the full pipe's reader open until continuation and flags are checked.
    report("network-spike-progress-control", "pass", "full-open-pipe-cleanup-continued-flags-restored")
    Darwin.close(descriptors[0]); descriptors[0] = -1
    networkSpikeProgress(.cleanupStart, to: descriptors[1])
    guard fcntl(descriptors[1], F_GETFL) == flags else { throw RootNetworkSpikeFailure.worker }
    report("network-spike-progress-control", "pass", "closed-pipe-progress-returned-flags-restored")
    for nonblocking in [false, true] {
        var empty: [Int32] = [-1, -1]
        try require(pipe(&empty) == 0, "empty-pipe-creation-failed")
        defer { empty.forEach { Darwin.close($0) } }
        let original = fcntl(empty[1], F_GETFL)
        try require(original >= 0, "empty-pipe-flags-unavailable")
        if nonblocking {
            try require(fcntl(empty[1], F_SETFL, original | O_NONBLOCK) == 0, "empty-pipe-nonblocking-setup-failed")
        }
        let beforeWrite = fcntl(empty[1], F_GETFL)
        try require(beforeWrite >= 0, "empty-pipe-before-write-flags-unavailable")
        networkSpikeProgress(.caseStart, to: empty[1])
        let afterWrite = fcntl(empty[1], F_GETFL)
        try require(afterWrite >= 0, "empty-pipe-after-write-flags-unavailable")
        try require(beforeWrite & (O_ACCMODE | O_NONBLOCK) == afterWrite & (O_ACCMODE | O_NONBLOCK), "empty-pipe-access-or-nonblocking-mode-changed")
        let readFlags = fcntl(empty[0], F_GETFL)
        try require(readFlags >= 0 && fcntl(empty[0], F_SETFL, readFlags | O_NONBLOCK) == 0, "empty-pipe-read-setup-failed")
        var delivered = [UInt8](repeating: 0, count: 512)
        let count = Darwin.read(empty[0], &delivered, delivered.count)
        let expected = Data("{\"event\":\"caseStart\",\"schemaVersion\":1,\"scope\":\"progress\"}\n".utf8)
        try require(count > 0 && Data(delivered.prefix(max(0, count))) == expected, "empty-pipe-progress-event-not-delivered")
        report("network-spike-progress-control", "pass", nonblocking ? "empty-nonblocking-pipe-event-delivered-mode-preserved" : "empty-blocking-pipe-event-delivered-mode-preserved")
    }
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

private func spikeForeground() throws {
    guard isatty(STDIN_FILENO) == 1 else { throw GuardFailure.invokingIdentity }
    let foreground = tcgetpgrp(STDIN_FILENO)
    guard foreground > 0 else { throw GuardFailure.terminalOwnership }
    guard foreground == getpgrp() else { throw GuardFailure.backgroundTerminal }
}

private func spikeChoice(_ text: String, cancellation: LaneCancellation) throws -> String {
    try spikeForeground()
    // Discard input typed before the prompt, so a stray buffered Return
    // cannot answer it.
    guard tcflush(STDIN_FILENO, TCIFLUSH) == 0 else { throw RootNetworkSpikeFailure.worker }
    networkSpikeProgress(.waitingForInput)
    print(text); fflush(stdout)
    var bytes: [UInt8] = []
    while bytes.count < 16 {
        if cancellation.isRequested { throw RootRunFailure.interrupted }
        try spikeForeground()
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

func networkSpikePreflight(selection: NetworkSpikeBatchSelection, cancellation: LaneCancellation) throws {
    networkSpikeProgress(.preflightStart)
    if cancellation.isRequested { throw RootRunFailure.interrupted }
    if !selection.onlinePreflightConfirmed {
        guard try spikePrompt("Plain-DNS preflight: disable Private Relay and encrypted-DNS profiles, and disconnect other point-to-point/VPN egress. These transports are outside the port-53 capture. Enter r then Return only after checking, or s then Return to stop.", cancellation: cancellation) else { throw RootRunFailure.interrupted }
    }
    networkSpikeProgress(.preflightConfirmed)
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
    networkSpikeProgress(.sessionBaselineStart)
    let wholeBaseline = try RootNetworkSpikeBaseline.capture(nonce: wholeNonce)
    networkSpikeProgress(.sessionBaselineComplete)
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
    // Measurement 7c: the batch-level probe controls gate later split cases' receipts.
    var lanProbeControls = NetworkSpikeLANProbeControls()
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
                networkSpikeProgress(.caseStart, caseID: caseID, method: .helperKill)
                runNonces.append(try rootNetworkSpikeHelperKill(invoking: invoking, source: source, runner: runner, cancellation: cancellation, invocation: invocation))
                networkSpikeProgress(.caseComplete, caseID: caseID, method: .helperKill)
                continue
            }
            for method in NetworkSpikePlan.methods(for: caseID) {
                if cancellation.isRequested { throw RootRunFailure.interrupted }
                networkSpikeProgress(.caseStart, caseID: caseID, method: method)
                let nonce = try networkSpikeNonce()
                runNonces.append(nonce)
                networkSpikeRecovery(source: source, nonce: nonce)
                networkSpikeProgress(.baselineVerificationStart, caseID: caseID, method: method)
                let supervisor = try RootNetworkSpikeSupervisor(nonce: nonce, source: source, invocation: invocation)
                let adapter = try RootNetworkSpikeCleanupAdapter(nonce: nonce)
                func cleanup() throws {
                    networkSpikeProgress(.cleanupStart, caseID: caseID, method: method)
                    try NetworkSpikeProgress.afterSuccess({
                        let results = try supervisor.cleanup(observe: adapter.observe, remove: adapter.remove)
                        guard results.allSatisfy({ $0.outcome == .removed || $0.outcome == .alreadyAbsent }) else {
                            if let manifest = supervisor.lastCleanupManifest {
                                networkSpikeReportCleanup(.init(caseID: caseID, method: method, manifest: manifest, results: results,
                                    unavailableErrno: adapter.unavailableErrno))
                            }
                            throw RootNetworkSpikeFailure.cleanup
                        }
                        networkSpikeProgress(.baselineVerificationStart, caseID: caseID, method: method)
                        try supervisor.verifyRestored()
                    }, completed: { _ in
                        networkSpikeProgress(.baselineVerificationComplete, caseID: caseID, method: method)
                        networkSpikeProgress(.cleanupComplete, caseID: caseID, method: method)
                    })
                }
                // Measurement 14: graded only once supervisor cleanup's outcome is known;
                // a failed cleanup still emits the verdict, so exposure evidence survives.
                var verdictEmitted = false
                func replacementVerdict(cleanupVerified: Bool) throws {
                    guard !verdictEmitted else { return }
                    verdictEmitted = true
                    if let facts = supervisor.replacementFacts {
                        let (observation, disposition) = NetworkSpikeInterpretation.replacement(facts.withCleanup(cleanupVerified))
                        try emit(.init(caseID: caseID, method: method, confidence: .measured, disposition: disposition, observation: observation,
                                       macOSBuild: build, elapsedMilliseconds: 0, capture: .init(), variant: .replacementVerdict))
                    }
                    if let facts = supervisor.readinessFailureFacts {
                        let (observation, disposition) = NetworkSpikeInterpretation.readinessFailure(facts.withCleanup(cleanupVerified))
                        try emit(.init(caseID: caseID, method: method, confidence: .measured, disposition: disposition, observation: observation,
                                       macOSBuild: build, elapsedMilliseconds: 0, capture: .init(), variant: .readinessFailureVerdict))
                    }
                    // Measurement 15: both markers graded, with the ungraded report beside them.
                    if let result = supervisor.markerResult {
                        let summary = NetworkSpikeMarkerSummary.compute(result, cleanupVerified: cleanupVerified)
                        networkSpikeReportMarkerSummary(.init(caseID: caseID, method: method, cleanupVerified: cleanupVerified, summary: summary))
                        for (graded, variant) in [(summary.primary, NetworkSpikeVariant.markerPrimaryVerdict), (summary.secondary, .markerSecondaryVerdict)] {
                            try emit(.init(caseID: caseID, method: method, confidence: .measured, disposition: graded.disposition,
                                           observation: graded.observation, macOSBuild: build, elapsedMilliseconds: 0, capture: .init(),
                                           variant: variant))
                        }
                    }
                    // Measurements 16 and 17: the primary boundary and the rule's later one graded, with the ungraded reports beside them.
                    if let result = supervisor.boundaryResult {
                        let rule: NetworkSpikeBoundaryRule = caseID.measurement == .readinessBoundary ? .separated : .consecutive
                        let summary = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: cleanupVerified, rule: rule)
                        networkSpikeReportBoundarySummary(.init(caseID: caseID, method: method, cleanupVerified: cleanupVerified, summary: summary))
                        // The summary grades exactly the rule's later boundary.
                        var verdicts = [(summary.primary, NetworkSpikeVariant.boundaryPrimaryVerdict)]
                        if rule == .separated, let readiness = summary.readiness { verdicts.append((readiness, .boundaryReadinessVerdict)) }
                        if rule == .consecutive, let secondary = summary.secondary { verdicts.append((secondary, .boundarySecondaryVerdict)) }
                        for (graded, variant) in verdicts {
                            try emit(.init(caseID: caseID, method: method, confidence: .measured, disposition: graded.disposition,
                                           observation: graded.observation, macOSBuild: build, elapsedMilliseconds: 0, capture: .init(),
                                           variant: variant))
                        }
                    }
                }
                do {
                    try supervisor.verifyBaseline()
                    networkSpikeProgress(.baselineVerificationComplete, caseID: caseID, method: method)
                    try supervisor.run(.init(caseID: caseID, method: method, uid: invoking.uid, gid: invoking.gid), cancellation: cancellation,
                                       report: { try emit(lanProbeControls.gate($0)) })
                    do { try cleanup() } catch { try? replacementVerdict(cleanupVerified: false); throw error }
                    try replacementVerdict(cleanupVerified: supervisor.departedCleanly)
                    guard supervisor.departedCleanly else { throw RootNetworkSpikeFailure.worker }
                    networkSpikeProgress(.caseComplete, caseID: caseID, method: method)
                } catch {
                    let failure = error
                    // Emit even if cleanup itself fails, after its stop/reap
                    // attempt, without substituting diagnostics for restoration.
                    defer {
                        networkSpikeReportWorkerFailure(caseID: caseID, method: method,
                            failure: supervisor.workerFailure,
                            parentError: networkSpikeWorkerFailure(failure, stage: .dispatch).errorID,
                            outcome: supervisor.workerOutcome)
                    }
                    networkSpikeProgress(.caseFailed, caseID: caseID, method: method)
                    do { try cleanup() } catch { try? replacementVerdict(cleanupVerified: false); throw error }
                    // A failed case never verifies cleanup for grading, but its exposure evidence is still graded.
                    try? replacementVerdict(cleanupVerified: false)
                    throw failure
                }
            }
        }
    }
    try networkSpikePreflight(selection: selection, cancellation: cancellation)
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
        networkSpikeProgress(.baselineVerificationStart)
        return try NetworkSpikeProgress.afterSuccess({
            try NetworkSpikeInterpretation.baselineAfterSettle(
                wait: { try networkSpikeAwaitBaseline(nonce: wholeNonce, expected: wholeBaseline) },
                classify: baselineDifference)
        }, completed: { difference in
            networkSpikeProgress(NetworkSpikeProgress.baselineResult(difference))
        })
    }
    var skipRemaining = false
    if offline {
        if let stillUp = NetworkSpikeOfflinePhase.interfacesStillUp(try RootNetworkSpikeBaseline.physicalInterfaceNames()) {
            print(stillUp); fflush(stdout)
            throw RootNetworkSpikeFailure.baseline
        }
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
    if restored { networkSpikeProgress(.sessionComplete) }
    return restored
}

private func networkSpikeAwaitBaseline(nonce: NetworkSpikeNonce, expected: NetworkSpikeBaseline) throws -> NetworkSpikeBaselineWaitOutcome {
    let deadline = ContinuousClock.now.advanced(by: .seconds(30))
    var nextProgress = ContinuousClock.now.advanced(by: .seconds(5))
    repeat {
        if try RootNetworkSpikeBaseline.capture(nonce: nonce) == expected { return .restored }
        if ContinuousClock.now >= nextProgress {
            networkSpikeProgress(.baselineSettling)
            nextProgress = ContinuousClock.now.advanced(by: .seconds(5))
        }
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
    // Every guard prefix ever recorded, removed entries included: no row of any shape may remain.
    for entry in ledger.manifest.entries {
        guard case .guardRoute = entry.resource else { continue }
        guard adapter.observe(entry.resource) == .absent else { throw RootNetworkSpikeFailure.cleanup }
    }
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
        networkSpikeProgress(.cleanupStart, caseID: .helperKill, method: .helperKill)
        try NetworkSpikeProgress.afterSuccess({
            let before = ledger.manifest
            let results = ledger.cleanup(observe: adapter.observe, remove: adapter.remove, save: file.save)
            guard results.allSatisfy({ $0.outcome == .removed || $0.outcome == .alreadyAbsent }) else {
                networkSpikeReportCleanup(.init(caseID: .helperKill, method: .helperKill, manifest: before, results: results,
                    unavailableErrno: adapter.unavailableErrno))
                throw RootNetworkSpikeFailure.cleanup
            }
            networkSpikeProgress(.baselineVerificationStart, caseID: .helperKill, method: .helperKill)
            guard try networkSpikeAwaitBaseline(nonce: nonce, expected: baseline) == .restored else {
                throw RootNetworkSpikeFailure.baseline
            }
        }, completed: { _ in
            networkSpikeProgress(.baselineVerificationComplete, caseID: .helperKill, method: .helperKill)
            networkSpikeProgress(.cleanupComplete, caseID: .helperKill, method: .helperKill)
        })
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
