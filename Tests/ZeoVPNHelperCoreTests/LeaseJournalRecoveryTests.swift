import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Golden journals for each crash window. Values are synthetic.
private let leaseOne = syntheticLeaseID(1)
private let leaseTwo = syntheticLeaseID(2)

private func journalText(
    schemaVersion: Int = 1,
    mode: String = "active",
    leases: [(LeaseID, ProfileID, OperationID, String)] = [],
    tombstones: [(OperationID, ProfileID)] = []
) -> String {
    let leaseItems = leases.map {
        "{\"createOperationID\":\"\($0.2.rawValue)\",\"leaseID\":\"\($0.0.rawValue)\",\"phase\":\"\($0.3)\",\"profileID\":\"\($0.1.rawValue)\"}"
    }
    let tombstoneItems = tombstones.map {
        "{\"createOperationID\":\"\($0.0.rawValue)\",\"profileID\":\"\($0.1.rawValue)\"}"
    }
    return "{\"leases\":[\(leaseItems.joined(separator: ","))],\"mode\":\"\(mode)\","
        + "\"schemaVersion\":\(schemaVersion),\"tombstones\":[\(tombstoneItems.joined(separator: ","))]}"
}

// MARK: Crash windows

@Test
func recordWithoutDirectoryStaysUntilRecovered() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal(journalText(leases: [(leaseOne, profileA, operationID(1), "active")]))

    let coordinator = sandbox.coordinator()
    #expect(coordinator.currentHealth().mode == .active)
    #expect(coordinator.currentHealth().activeLeaseCount == 1)
    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .alreadyAbsent)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
}

@Test
func recordWithoutDirectoryIsAlreadyAbsentInUnregister() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal(journalText(leases: [(leaseOne, profileA, operationID(1), "active")]))

    let result = try beginResult(sandbox.coordinator())
    #expect(result.outcome == .complete)
    #expect(result.leases == [LeaseCleanupResult(leaseID: leaseOne, outcome: .alreadyAbsent)])
}

@Test
func interruptedRemovalFinishesOnStartup() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseOne.rawValue)
    try sandbox.writeJournal(journalText(leases: [
        (leaseOne, profileA, operationID(1), "removing"),
        (leaseTwo, profileB, operationID(2), "active"),
    ]))
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseTwo.rawValue)

    let coordinator = sandbox.coordinator()
    #expect(!sandbox.leaseDirectoryExists(leaseOne))
    // Active records are untouched.
    #expect(sandbox.leaseDirectoryExists(leaseTwo))
    #expect(coordinator.currentHealth().activeLeaseCount == 1)

    let journal = try journalSnapshot(sandbox)
    #expect(journal.leases.map(\.leaseID) == [leaseTwo])
    #expect(journal.tombstones == [.init(createOperationID: operationID(1), profileID: profileA)])
    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .alreadyAbsent)
}

@Test
func interruptedRemovalThatFailsAgainStaysCleanupPending() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseOne.rawValue)
    try sandbox.writeJournal(journalText(leases: [(leaseOne, profileA, operationID(1), "removing")]))

    sandbox.fileSystem.inject(.removeDirectory)
    let coordinator = sandbox.coordinator()
    sandbox.fileSystem.clearFaults()
    #expect(sandbox.leaseDirectoryExists(leaseOne))
    #expect(coordinator.currentHealth().activeLeaseCount == 1)
    #expect(try journalSnapshot(sandbox).leases.first?.phase == .removing)

    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
}

@Test
func strayTemporaryJournalIsDeletedOnStartup() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal(journalText())
    let temporary = sandbox.root + "/journal.json.tmp"
    try Data("partial".utf8).write(to: URL(fileURLWithPath: temporary))

    let coordinator = sandbox.coordinator()
    #expect(!FileManager.default.fileExists(atPath: temporary))
    #expect(coordinator.currentHealth().mode == .active)
}

@Test
func quiescingModeSurvivesRestart() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    _ = try beginResult(coordinator)

    let restarted = sandbox.coordinator()
    #expect(restarted.currentHealth().mode == .quiescing)
    #expect(errorCode(send(restarted, .leaseCreate, createPayload(profileA, operationID(1)))) == .quiescing)
    // Cancel after restart: nothing is running, so it is allowed.
    #expect(try cancelOutcome(restarted) == .active)
    _ = try createLease(restarted, profileA, operationID(1))
}

// MARK: Degraded mode

private func expectDegraded(
    _ sandbox: LeaseStoreSandbox,
    reportedLeases: [LeaseID],
    unregisterRefused: Bool = false,
    sourceLocation: SourceLocation = #_sourceLocation
) throws {
    let before = sandbox.journalBytes()
    let coordinator = sandbox.coordinator()

    let health = coordinator.currentHealth()
    #expect(health.mode == .quiescing, sourceLocation: sourceLocation)
    #expect(Int(health.activeLeaseCount) == min(reportedLeases.count, 128), sourceLocation: sourceLocation)

    let probe = [UInt8](repeating: 3, count: 32)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .quiescing, sourceLocation: sourceLocation)
    #expect(errorCode(send(coordinator, .leaseQuery, queryPayload(profileA, leaseOne, probe))) == .quiescing, sourceLocation: sourceLocation)
    #expect(errorCode(send(coordinator, .leaseRemove, removePayload(profileA, leaseOne, probe))) == .quiescing, sourceLocation: sourceLocation)
    #expect(errorCode(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .quiescing, sourceLocation: sourceLocation)
    #expect(errorCode(send(coordinator, .lifecycleCancelUnregister, cancelPayload())) == .quiescing, sourceLocation: sourceLocation)

    if unregisterRefused {
        // Unaccounted state is never reported as a complete cleanup.
        #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure, sourceLocation: sourceLocation)
    } else {
        let result = try beginResult(coordinator)
        let expected = reportedLeases.prefix(128).map { LeaseCleanupResult(leaseID: $0, outcome: .failed(.journalInvalid)) }
        #expect(result.leases == Array(expected), sourceLocation: sourceLocation)
        #expect(result.outcome == (expected.isEmpty ? .complete : .partial), sourceLocation: sourceLocation)
    }

    // Manual recovery only: the journal is byte-identical and no lease
    // directory was removed.
    #expect(sandbox.journalBytes() == before, sourceLocation: sourceLocation)
    for leaseID in reportedLeases {
        #expect(sandbox.leaseDirectoryExists(leaseID), sourceLocation: sourceLocation)
    }
}

@Test
func futureSchemaVersionDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseOne.rawValue)
    try sandbox.writeJournal(journalText(schemaVersion: LeaseJournalSnapshot.currentSchemaVersion + 1, leases: [(leaseOne, profileA, operationID(1), "active")]))
    try expectDegraded(sandbox, reportedLeases: [leaseOne])
}

@Test
func corruptJournalDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseOne.rawValue)
    try sandbox.writeJournal("{\"schemaVersion\":1,\"mode\":\"act")
    try expectDegraded(sandbox, reportedLeases: [leaseOne])
}

@Test
func corruptJournalWithEmptyLeasesRefusesLeaseOperationsButCompletesUnregister() throws {
    // `leases/` is verifiably empty, so `complete` is the true answer.
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal("not json")
    try expectDegraded(sandbox, reportedLeases: [])
}

@Test
func missingJournalWithNonLeaseEntryRefusesUnregister() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/not-a-lease")
    try expectDegraded(sandbox, reportedLeases: [], unregisterRefused: true)
    #expect(sandbox.leaseDirectoryNames() == ["not-a-lease"])
}

@Test
func corruptJournalWithLeaseAndNonLeaseEntriesRefusesUnregister() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseOne.rawValue)
    try Data("x".utf8).write(to: URL(fileURLWithPath: sandbox.leasesPath + "/stray"))
    try sandbox.writeJournal("not json")
    try expectDegraded(sandbox, reportedLeases: [leaseOne], unregisterRefused: true)
}

@Test
func fifoAtJournalPathDegradesWithoutBlocking() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    #expect(mkfifo(sandbox.journalPath, 0o600) == 0)

    // Construct on another thread so a blocking open shows up as a failure
    // instead of hanging the run.
    let done = DispatchSemaphore(value: 0)
    let box = CoordinatorBox()
    let fileSystem = sandbox.fileSystem
    let root = sandbox.root
    Thread.detachNewThread {
        box.value = LeaseCoordinator(root: root, expectedOwnerUID: getuid(), random: SequenceRandomSource(), fileSystem: fileSystem)
        done.signal()
    }
    if done.wait(timeout: .now() + 5) == .timedOut {
        Issue.record("opening a FIFO journal blocked")
        // Release the blocked reader so the thread can finish.
        let writer = open(sandbox.journalPath, O_WRONLY | O_NONBLOCK)
        if writer >= 0 { close(writer) }
        done.wait()
        return
    }
    let coordinator = try #require(box.value)
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .quiescing)
}

private final class CoordinatorBox: @unchecked Sendable {
    var value: LeaseCoordinator?
}

@Test
func invalidJournalContentsDegrade() throws {
    // Duplicate create-operation IDs across a lease and a tombstone.
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal(journalText(
        leases: [(leaseOne, profileA, operationID(1), "active")],
        tombstones: [(operationID(1), profileA)]
    ))
    try expectDegraded(sandbox, reportedLeases: [])
}

@Test
func nonCanonicalIdentifierInJournalDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal(journalText().replacingOccurrences(
        of: "\"tombstones\":[]",
        with: "\"tombstones\":[{\"createOperationID\":\"0000CAFE-0000-4000-8000-000000000001\",\"profileID\":\"\(profileA.rawValue)\"}]"
    ))
    try expectDegraded(sandbox, reportedLeases: [])
}

@Test
func missingJournalWithLeaseDirectoriesDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseOne.rawValue)
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + leaseTwo.rawValue)
    try expectDegraded(sandbox, reportedLeases: [leaseOne, leaseTwo])
    #expect(sandbox.journalBytes() == nil)
}

@Test
func missingJournalWithEmptyLeasesIsAFreshStore() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let coordinator = sandbox.coordinator()
    #expect(coordinator.currentHealth().mode == .active)
    _ = try createLease(coordinator, profileA, operationID(1))
}

@Test
func journalOverLeaseBoundDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let leases = (0..<129).map { (syntheticLeaseID($0 + 1), profileA, operationID($0), "active") }
    try sandbox.writeJournal(journalText(leases: leases))
    try expectDegraded(sandbox, reportedLeases: [])
}

@Test
func journalOverTombstoneBoundDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let tombstones = (0..<1_025).map { (operationID($0), profileA) }
    try sandbox.writeJournal(journalText(tombstones: tombstones))
    try expectDegraded(sandbox, reportedLeases: [])
}

@Test
func oversizedJournalDegrades() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    try sandbox.writeJournal(journalText() + String(repeating: " ", count: 1_048_577))
    try expectDegraded(sandbox, reportedLeases: [])
}

@Test
func journalAtExactByteLimitIsAccepted() throws {
    // Positive control for the bound: trailing whitespace is valid JSON.
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let text = journalText()
    try sandbox.writeJournal(text + String(repeating: " ", count: 1_048_576 - text.utf8.count))
    #expect(sandbox.coordinator().currentHealth().mode == .active)
}

@Test
func unregisterReportsCappedEntriesWhenDegraded() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let ids = (1...130).map(syntheticLeaseID)
    for id in ids {
        try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + id.rawValue)
    }
    try expectDegraded(sandbox, reportedLeases: ids)
}

// MARK: Store verification

@Test
func groupReadableRootIsRefusedAndNotRepaired() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    #expect(chmod(sandbox.root, 0o750) == 0)

    let coordinator = sandbox.coordinator()
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .quiescing)
    // Unknown state never reports a complete unregister.
    #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)

    var status = stat()
    #expect(lstat(sandbox.root, &status) == 0)
    #expect(status.st_mode & 0o7777 == 0o750)
    #expect(sandbox.journalBytes() == nil)
}

@Test
func wrongOwnerIsRefused() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let coordinator = LeaseCoordinator(
        root: sandbox.root,
        expectedOwnerUID: getuid() &+ 1,
        random: SequenceRandomSource(),
        fileSystem: sandbox.fileSystem
    )
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)
}

@Test
func groupWritableLeasesDirectoryIsRefused() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    #expect(chmod(sandbox.leasesPath, 0o770) == 0)
    let coordinator = sandbox.coordinator()
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)
}

@Test
func symlinkInRootPathIsRefused() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.prepareRoot()
    let link = sandbox.base + "/link"
    #expect(symlink(sandbox.root, link) == 0)
    let coordinator = LeaseCoordinator(
        root: link,
        expectedOwnerUID: getuid(),
        random: SequenceRandomSource(),
        fileSystem: sandbox.fileSystem
    )
    #expect(coordinator.currentHealth().mode == .quiescing)

    // Positive control: the same store through its real path is served.
    #expect(sandbox.coordinator().currentHealth().mode == .active)
}

@Test
func symlinkedLeasesDirectoryIsRefused() throws {
    let sandbox = try LeaseStoreSandbox()
    try sandbox.makePrivateDirectory(sandbox.root)
    let elsewhere = sandbox.base + "/elsewhere"
    try sandbox.makePrivateDirectory(elsewhere)
    #expect(symlink(elsewhere, sandbox.leasesPath) == 0)
    #expect(sandbox.coordinator().currentHealth().mode == .quiescing)
}

@Test
func productionInitializerWithoutRootPrivilegeIsDegraded() throws {
    // The test runner is not root, so the production path must refuse service
    // without touching the file system.
    try #require(geteuid() != 0)
    let coordinator = LeaseCoordinator()
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .quiescing)
    #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)
    #expect(errorCode(send(coordinator, .lifecycleCancelUnregister, cancelPayload())) == .quiescing)
}
