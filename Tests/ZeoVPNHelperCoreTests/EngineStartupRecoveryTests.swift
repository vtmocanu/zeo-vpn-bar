import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Helper start with engines left in the journal by a previous helper, and the
// sweep of the reserved range. Doubles only: no signal is sent.

private let recordedAttempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000001")!
private let recordedProcess = EngineProcessIdentity(processID: 4_242, startSeconds: 1_700_000_000, startMicroseconds: 7)

private func journal(uid: Int = 34_000, quarantine: [Int] = []) -> String {
    let engine = "{\"attemptID\":\"\(recordedAttempt.rawValue)\",\"engineGID\":\(uid),\"engineUID\":\(uid),\"interfaceUnit\":256,"
        + "\"processID\":\(recordedProcess.processID),\"processStartMicroseconds\":\(recordedProcess.startMicroseconds),"
        + "\"processStartSeconds\":\(recordedProcess.startSeconds)}"
    let lease = "{\"createOperationID\":\"\(operationID(1).rawValue)\",\"engine\":\(engine),\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\","
        + "\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"}"
    return "{\"leases\":[\(lease)],\"mode\":\"active\",\"quarantinedIdentities\":[\(quarantine.map(String.init).joined(separator: ","))],"
        + "\"schemaVersion\":2,\"tombstones\":[]}"
}

private func prepared(_ text: String, identityFile: Bool = true) throws -> LeaseStoreSandbox {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let directory = sandbox.leasesPath + "/" + syntheticLeaseID(1).rawValue
    try sandbox.makePrivateDirectory(directory)
    if identityFile {
        try Data([1, 2, 3]).write(to: URL(fileURLWithPath: directory + "/client.p12"))
    }
    try sandbox.writeJournal(text)
    return sandbox
}

private func coordinator(_ sandbox: LeaseStoreSandbox, _ harness: EngineHarness) -> LeaseCoordinator {
    LeaseCoordinator(
        root: sandbox.root,
        expectedOwnerUID: getuid(),
        random: sandbox.random,
        fileSystem: sandbox.fileSystem,
        engineEnvironment: harness.environment()
    )
}

@Suite("Helper: engine recovery at helper start")
struct EngineStartupRecoveryTests {
    /// Every recorded fact matches: the process is signalled from the
    /// helper's context, the UID swept, `client.p12` unlinked, the record
    /// cleared, and the lease can then be removed.
    @Test(arguments: [fakeStagedRunner, fakeStagedOpenVPNRunner])
    func aJournaledEngineIsSignalledSweptAndCleared(runner: String) throws {
        let sandbox = try prepared(journal())
        let harness = EngineHarness()
        harness.processes.setInspected(InspectedProcess(
            effectiveUID: 34_000, realUID: 34_000, identity: recordedProcess, executablePath: runner
        ))
        let coordinator = coordinator(sandbox, harness)
        #expect(harness.processes.killedFromHelper == [recordedProcess.processID])
        #expect(coordinator.engineSupervisor.journaledProcessReports.isEmpty)
        #expect(harness.processes.sweptUIDs == [34_000])
        let snapshot = try journalSnapshot(sandbox)
        #expect(snapshot.leases.first?.engine == nil)
        #expect(snapshot.quarantinedIdentities.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: sandbox.leasesPath + "/" + syntheticLeaseID(1).rawValue + "/client.p12"))
        #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
    }

    /// Staged runner generations without a holder are removed only once
    /// the previous helper's journaled engine is cleared, after its process
    /// was checked against its staged path.
    @Test
    func unheldGenerationsAreRemovedOnceThePreviousEngineIsCleared() throws {
        let sandbox = try prepared(journal())
        let harness = EngineHarness()
        harness.processes.setInspected(InspectedProcess(
            effectiveUID: 34_000, realUID: 34_000, identity: recordedProcess, executablePath: fakeStagedRunner
        ))
        _ = coordinator(sandbox, harness)
        #expect(harness.processes.killedFromHelper == [recordedProcess.processID])
        #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
        #expect(harness.staging.prunes == 1)
        #expect(harness.openVPNStaging.prunes == 1)
    }

    /// A process ID that matches only some of the recorded facts is not
    /// signalled; the UID sweep still runs.
    @Test(arguments: [
        InspectedProcess(effectiveUID: 34_000, realUID: 34_000, identity: EngineProcessIdentity(processID: 4_242, startSeconds: 1, startMicroseconds: 7), executablePath: fakeStagedRunner),
        InspectedProcess(effectiveUID: 501, realUID: 501, identity: recordedProcess, executablePath: fakeStagedRunner),
        InspectedProcess(effectiveUID: 34_001, realUID: 34_001, identity: recordedProcess, executablePath: fakeStagedRunner),
        InspectedProcess(effectiveUID: 34_000, realUID: 34_000, identity: recordedProcess, executablePath: "/usr/bin/other"),
        InspectedProcess(effectiveUID: 34_000, realUID: 34_000, identity: recordedProcess, executablePath: "/staged/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"),
        InspectedProcess(effectiveUID: 34_000, realUID: 34_000, identity: recordedProcess, executablePath: nil),
    ])
    func aPartialMatchIsNotSignalled(inspected: InspectedProcess) throws {
        let sandbox = try prepared(journal())
        let harness = EngineHarness()
        harness.processes.setInspected(inspected)
        let coordinator = coordinator(sandbox, harness)
        #expect(harness.processes.killedFromHelper.isEmpty)
        // A12 item 13: reported instead of signalled.
        let reports = coordinator.engineSupervisor.journaledProcessReports
        #expect(reports.map(\.processID) == [recordedProcess.processID])
        #expect(reports.first?.mismatched.isEmpty == false)
        #expect(harness.processes.sweptUIDs == [34_000])
        #expect(try journalSnapshot(sandbox).leases.first?.engine == nil)
    }

    /// The range sweep: only UIDs with no user or group record and a process
    /// running under them are swept; a lookup error skips the UID; an empty
    /// quarantined UID is released and one that keeps survivors is
    /// quarantined.
    @Test
    func theReservedRangeIsSweptWhereProcessesRun() throws {
        let sandbox = try prepared(journal(quarantine: [34_020]), identityFile: false)
        let harness = EngineHarness()
        harness.directory.lock.withLock {
            harness.directory.answers = [34_011: .recordExists, 34_012: .lookupFailed]
        }
        for uid: UInt32 in [34_010, 34_011, 34_012] {
            harness.processes.setSurvivors([Int32(uid) + 1_000], for: uid)
        }
        _ = coordinator(sandbox, harness)
        #expect(harness.processes.sweptUIDs == [34_000, 34_010])
        #expect(try journalSnapshot(sandbox).quarantinedIdentities.isEmpty)

        let stubborn = try prepared(journal(), identityFile: false)
        let second = EngineHarness()
        second.processes.stubbornSurvivors = true
        second.processes.setSurvivors([9_999], for: 34_050)
        _ = coordinator(stubborn, second)
        #expect(try journalSnapshot(stubborn).quarantinedIdentities == [34_050])
    }

    /// A12 item 10: a corrupt journal still gets the range sweep; nothing is
    /// torn down per record and the journal is not rewritten.
    @Test
    func aCorruptJournalStillSweepsTheRange() throws {
        let sandbox = try prepared("{not json", identityFile: false)
        let harness = EngineHarness()
        harness.processes.setSurvivors([7_000], for: 34_000)
        let before = sandbox.journalBytes()
        let coordinator = coordinator(sandbox, harness)
        #expect(coordinator.currentHealth().mode == .quiescing)
        #expect(harness.processes.sweptUIDs == [34_000])
        #expect(harness.processes.killedFromHelper.isEmpty)
        #expect(sandbox.journalBytes() == before)
    }

    /// A14 item 14: a store that cannot be opened (here, a root that is not
    /// the expected owner's private directory) still gets the range sweep.
    @Test
    func anUnverifiableStoreStillSweepsTheRange() throws {
        let sandbox = try LeaseStoreSandbox()
        try sandbox.prepareRoot()
        #expect(chmod(sandbox.root, 0o755) == 0)
        let harness = EngineHarness()
        harness.processes.setSurvivors([7_000], for: 34_001)
        let coordinator = coordinator(sandbox, harness)
        #expect(coordinator.currentHealth().mode == .quiescing)
        #expect(harness.processes.sweptUIDs == [34_001])
        #expect(sandbox.journalBytes() == nil)
    }
}
