import CryptoKit
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// MARK: Verifier

@Test
func verifierMatchesKnownVector() throws {
    // SHA256("zeovpnbar-lease-capability-v1" || 0x00...0x1f), computed offline.
    let expectedHex = "74f6a039306cc81975a5f0b80e055666d067335bf7916188214d4e56d67141f6"
    let expectedBytes = stride(from: 0, to: expectedHex.count, by: 2).map { offset -> UInt8 in
        let start = expectedHex.index(expectedHex.startIndex, offsetBy: offset)
        return UInt8(expectedHex[start..<expectedHex.index(start, offsetBy: 2)], radix: 16)!
    }
    let expected = try #require(CapabilityVerifier(digestBytes: expectedBytes))
    let derived = CapabilityVerifier.derive(from: capability(Array(0..<32)))
    #expect(derived.matches(expected))

    // Negative control: any other capability derives a different verifier.
    let other = CapabilityVerifier.derive(from: capability(Array(1...32)))
    #expect(!other.matches(expected))
    #expect(!derived.matches(CapabilityVerifier.placeholder))
}

@Test
func verifierHasNoDiagnosticSurface() {
    let verifier = CapabilityVerifier.derive(from: capability(Array(0..<32)))
    #expect(Mirror(reflecting: verifier).children.isEmpty)
    #expect(!String(describing: verifier).contains("74f6a0"))
    #expect((verifier as Any) as? any Equatable == nil)
    #expect((verifier as Any) as? any Hashable == nil)
    #expect((verifier as Any) as? any CustomStringConvertible == nil)
    #expect((verifier as Any) as? any CustomDebugStringConvertible == nil)
}

// MARK: lease.create

@Test
func createReturnsCanonicalLeaseIDAndOwnerOnlyDirectory() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    #expect(lease.leaseID.rawValue == lease.leaseID.rawValue.lowercased())
    #expect(LeaseID(rawValue: lease.leaseID.rawValue) == lease.leaseID)
    #expect(lease.capabilityBytes.count == 32)

    var status = stat()
    #expect(lstat(sandbox.leasesPath + "/" + lease.leaseID.rawValue, &status) == 0)
    #expect(status.st_mode & S_IFMT == S_IFDIR)
    #expect(status.st_mode & 0o7777 == 0o700)
    #expect(lstat(sandbox.root, &status) == 0)
    #expect(status.st_mode & 0o7777 == 0o700)

    let journal = try journalSnapshot(sandbox)
    #expect(journal.leases.map(\.leaseID) == [lease.leaseID])
    #expect(journal.leases.first?.phase == .active)
    #expect(try queryState(coordinator, profileA, lease) == .active)
}

@Test
func randomFailureAbortsCreateAndLeavesRootByteIdentical() throws {
    let sandbox = try LeaseStoreSandbox()
    _ = try createLease(sandbox.coordinator(), profileA, operationID(1))
    let before = sandbox.treeSnapshot()

    let failing = FailingRandomSource()
    let coordinator = sandbox.coordinator(random: failing)
    let body = send(coordinator, .leaseCreate, createPayload(profileA, operationID(2)))
    #expect(errorCode(body) == .internalFailure)
    #expect(failing.callCount == 1)
    #expect(sandbox.treeSnapshot() == before)

    // Positive control: the same request succeeds with a working source, so the
    // operation ID was not consumed and no fallback generator ran.
    let working = sandbox.coordinator()
    _ = try createLease(working, profileA, operationID(2))
}

@Test
func createReplayIsStateIdempotentAndCrossProfileReplayConflicts() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    let replay = try ResultPayloadDecoders.decodeLeaseCreate(
        try successResult(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1))))
    )
    switch consume replay {
    case .alreadyCreated(let leaseID):
        #expect(leaseID == lease.leaseID)
    case .created:
        Issue.record("a replay must not mint a second capability")
    }
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileB, operationID(1)))) == .conflict)
    #expect(sandbox.leaseDirectoryNames() == [lease.leaseID.rawValue])
}

@Test
func removedCreateOperationIDCannotBeReused() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .conflict)
    // Positive control: a fresh operation ID creates.
    _ = try createLease(coordinator, profileA, operationID(2))
}

@Test
func capacityIsEnforcedAt128TrackedLeases() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    var created: [CreatedLease] = []
    for n in 0..<128 {
        created.append(try createLease(coordinator, profileA, operationID(n)))
    }
    #expect(coordinator.currentHealth().activeLeaseCount == 128)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(500)))) == .conflict)
    #expect(sandbox.leaseDirectoryNames().count == 128)

    // A cleanup-pending lease still occupies its slot.
    let first = created[0]
    sandbox.fileSystem.inject(.removeDirectory)
    #expect(errorCode(send(coordinator, .leaseRemove, removePayload(profileA, first.leaseID, first.capabilityBytes))) == .internalFailure)
    #expect(try queryState(coordinator, profileA, first) == .cleanupPending)
    #expect(coordinator.currentHealth().activeLeaseCount == 128)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(500)))) == .conflict)

    // Finishing the removal frees exactly one slot.
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, first.leaseID, first.capabilityBytes))) == .removed)
    _ = try createLease(coordinator, profileA, operationID(500))
}

@Test
func createJournalFailureAppliesNothingAndKeepsOperationID() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    sandbox.fileSystem.inject(.createFile)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .internalFailure)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
    // Positive control: the retry with the same operation ID creates.
    _ = try createLease(coordinator, profileA, operationID(1))
}

@Test
func createDirectoryFailureRollsBackRecord() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    sandbox.fileSystem.inject(.makeDirectory)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .internalFailure)
    #expect(try journalSnapshot(sandbox).leases.isEmpty)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
    _ = try createLease(coordinator, profileA, operationID(1))
}

// MARK: Tuple checks (query / remove)

@Test
func queryRequiresEveryPartOfTheTuple() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    let wrongCapability = lease.capabilityBytes.map { $0 ^ 0xFF }

    // Positive control.
    #expect(try queryState(coordinator, profileA, lease) == .active)
    // Right lease and capability, wrong profile.
    #expect(errorCode(send(coordinator, .leaseQuery, queryPayload(profileB, lease.leaseID, lease.capabilityBytes))) == .notFound)
    // Right profile and lease, wrong capability.
    #expect(errorCode(send(coordinator, .leaseQuery, queryPayload(profileA, lease.leaseID, wrongCapability))) == .notFound)
    // Unknown lease.
    #expect(errorCode(send(coordinator, .leaseQuery, queryPayload(profileA, syntheticLeaseID(1), lease.capabilityBytes))) == .notFound)
}

@Test
func removeWithWrongProfileLeavesLeaseUntouched() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    #expect(errorCode(send(coordinator, .leaseRemove, removePayload(profileB, lease.leaseID, lease.capabilityBytes))) == .notFound)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))
    #expect(try queryState(coordinator, profileA, lease) == .active)
}

@Test
func removeWithWrongCapabilityLeavesLeaseUntouched() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    let wrongCapability = lease.capabilityBytes.map { $0 ^ 0x01 }

    #expect(errorCode(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, wrongCapability))) == .notFound)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))

    // Positive control: the exact tuple removes, and a repeat is idempotent.
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
    #expect(!sandbox.leaseDirectoryExists(lease.leaseID))
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .alreadyAbsent)
    #expect(errorCode(send(coordinator, .leaseQuery, queryPayload(profileA, lease.leaseID, lease.capabilityBytes))) == .notFound)
}

@Test
func removeOfUnknownLeaseIsAlreadyAbsent() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let body = send(coordinator, .leaseRemove, removePayload(profileA, syntheticLeaseID(7), Array(repeating: 1, count: 32)))
    #expect(try removeOutcome(body) == .alreadyAbsent)
}

@Test
func removeOfLeaseWhoseDirectoryVanishedIsAlreadyAbsent() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    #expect(rmdir(sandbox.leasesPath + "/" + lease.leaseID.rawValue) == 0)
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .alreadyAbsent)
    #expect(try journalSnapshot(sandbox).leases.isEmpty)
}

@Test
func removeCleanupFailureIsRetryableAndCleanupPending() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    sandbox.fileSystem.inject(.removeDirectory)
    let failed = send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
    guard case .failure(let error) = failed else {
        Issue.record("expected a failure")
        return
    }
    #expect(error.code == .internalFailure)
    #expect(error.retryable)
    #expect(try queryState(coordinator, profileA, lease) == .cleanupPending)
    #expect(try journalSnapshot(sandbox).leases.first?.phase == .removing)
    #expect(coordinator.currentHealth().activeLeaseCount == 1)

    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
}

@Test
func removeIntentIsJournaledBeforeTheDirectoryIsRemoved() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    // Fail the intent write: nothing on disk or in memory may change.
    sandbox.fileSystem.inject(.createFile)
    #expect(errorCode(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .internalFailure)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))
    #expect(try journalSnapshot(sandbox).leases.first?.phase == .active)
    #expect(try queryState(coordinator, profileA, lease) == .active)

    // Positive control: the retry removes.
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
}

@Test
func foreignLeaseDirectoryIsNeverRemoved() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    #expect(chmod(sandbox.leasesPath + "/" + lease.leaseID.rawValue, 0o755) == 0)

    // A permanent condition: non-retryable, lease still active, directory kept.
    let removeBody = send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
    #expect(errorCode(removeBody) == .conflict)
    if case .failure(let error) = removeBody { #expect(!error.retryable) }
    #expect(try queryState(coordinator, profileA, lease) == .active)
    #expect(errorCode(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .conflict)
    #expect(try queryState(coordinator, profileA, lease) == .active)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))

    let result = try beginResult(coordinator)
    #expect(result.outcome == .partial)
    #expect(result.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .failed(.ownershipMismatch))])
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))
}

// MARK: lease.recover

@Test
func recoverRemovesLiveLeaseOfSameProfile() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
    #expect(!sandbox.leaseDirectoryExists(lease.leaseID))
    // Idempotent: the tombstone answers a repeat.
    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .alreadyAbsent)
}

@Test
func recoverAcrossProfilesConflictsAndNeverTouchesTheLease() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    #expect(errorCode(send(coordinator, .leaseRecover, recoverPayload(profileB, operationID(1)))) == .conflict)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))
    #expect(try queryState(coordinator, profileA, lease) == .active)

    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
    // A tombstone bound to another profile also conflicts.
    #expect(errorCode(send(coordinator, .leaseRecover, recoverPayload(profileB, operationID(1)))) == .conflict)
}

@Test
func recoverOfUnknownOperationBurnsTheOperationID() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()

    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(9)))) == .alreadyAbsent)
    #expect(try journalSnapshot(sandbox).tombstones == [.init(createOperationID: operationID(9), profileID: profileA)])
    // A delayed create with the burned ID cannot resurrect a lease.
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(9)))) == .conflict)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
    // Positive control: another operation ID still creates.
    _ = try createLease(coordinator, profileA, operationID(10))
}

@Test
func lostCreateReplyIsRecoveredThenRetriedWithNewOperationID() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    // The reply (and its capability) is dropped on the floor.
    _ = send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))
    #expect(sandbox.leaseDirectoryNames().count == 1)

    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
    _ = try createLease(coordinator, profileA, operationID(2))
}

@Test
func tombstonesAreEvictedFirstInFirstOut() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    for n in 0...1_024 {
        #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(n)))) == .alreadyAbsent)
    }
    let journal = try journalSnapshot(sandbox)
    #expect(journal.tombstones.count == 1_024)
    #expect(journal.tombstones.first?.createOperationID == operationID(1))
    #expect(journal.tombstones.last?.createOperationID == operationID(1_024))
}

// MARK: Helper restart

@Test
func helperRestartLosesVerifiersAndRequiresRecover() throws {
    let sandbox = try LeaseStoreSandbox()
    let lease = try createLease(sandbox.coordinator(), profileA, operationID(1))

    let restarted = sandbox.coordinator()
    #expect(restarted.currentHealth().activeLeaseCount == 1)
    #expect(errorCode(send(restarted, .leaseQuery, queryPayload(profileA, lease.leaseID, lease.capabilityBytes))) == .notFound)
    #expect(errorCode(send(restarted, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .notFound)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))

    #expect(try recoverOutcome(send(restarted, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
    #expect(restarted.currentHealth().activeLeaseCount == 0)
}

// MARK: Request validation

@Test
func malformedPayloadsAreRejectedBeforeAnyState() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()

    let traversal = JSONValue.object([
        "operationID": .string(operationID(1).rawValue),
        "profileID": .string("../../etc"),
    ])
    #expect(errorCode(send(coordinator, .leaseCreate, traversal)) == .invalidArgument)

    let extraField = JSONValue.object([
        "operationID": .string(operationID(1).rawValue),
        "profileID": .string(profileA.rawValue),
        "path": .string("/tmp"),
    ])
    #expect(errorCode(send(coordinator, .leaseCreate, extraField)) == .invalidRequest)

    let traversalLease = JSONValue.object([
        "capability": .string(String(repeating: "A", count: 43)),
        "leaseID": .string("../leases"),
        "profileID": .string(profileA.rawValue),
    ])
    #expect(errorCode(send(coordinator, .leaseRemove, traversalLease)) == .invalidArgument)

    let shortCapability = JSONValue.object([
        "capability": .string("AAAA"),
        "leaseID": .string(syntheticLeaseID(1).rawValue),
        "profileID": .string(profileA.rawValue),
    ])
    #expect(errorCode(send(coordinator, .leaseQuery, shortCapability)) == .invalidArgument)
    #expect(errorCode(send(coordinator, .health, .object([:]))) == .invalidRequest)
    #expect(sandbox.leaseDirectoryNames().isEmpty)

    // Positive control.
    _ = try createLease(coordinator, profileA, operationID(1))
}

// MARK: Tombstones across restart

@Test
func removedCreateOperationIDStaysBurnedAcrossRestart() throws {
    let sandbox = try LeaseStoreSandbox()
    let first = sandbox.coordinator()
    let lease = try createLease(first, profileA, operationID(1))
    #expect(try removeOutcome(send(first, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)

    let restarted = sandbox.coordinator()
    #expect(errorCode(send(restarted, .leaseCreate, createPayload(profileA, operationID(1)))) == .conflict)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
    // Positive control: a fresh operation ID creates after the restart.
    _ = try createLease(restarted, profileA, operationID(2))
}

@Test
func burnedRecoverOperationIDStaysBurnedAcrossRestart() throws {
    let sandbox = try LeaseStoreSandbox()
    #expect(try recoverOutcome(send(sandbox.coordinator(), .leaseRecover, recoverPayload(profileA, operationID(9)))) == .alreadyAbsent)

    let restarted = sandbox.coordinator()
    #expect(errorCode(send(restarted, .leaseCreate, createPayload(profileA, operationID(9)))) == .conflict)
    #expect(errorCode(send(restarted, .leaseRecover, recoverPayload(profileB, operationID(9)))) == .conflict)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
}

// MARK: Commit point

/// The directory sync after a successful rename fails: the write is committed,
/// so memory must follow the journal, and a restart must agree.
@Test
func createIsCommittedWhenOnlyTheDirectorySyncFails() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    // First sync is the temp file (let through), second is the root directory.
    sandbox.fileSystem.inject(.synchronize, skip: 1)
    let lease = try createLease(coordinator, profileA, operationID(1))
    #expect(coordinator.currentHealth().activeLeaseCount == 1)
    #expect(try journalSnapshot(sandbox).leases.map(\.leaseID) == [lease.leaseID])
    #expect(sandbox.coordinator().currentHealth().activeLeaseCount == 1)
}

@Test
func recoverTombstoneIsCommittedWhenOnlyTheDirectorySyncFails() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    sandbox.fileSystem.inject(.synchronize, skip: 1)
    #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(9)))) == .alreadyAbsent)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(9)))) == .conflict)
    #expect(try journalSnapshot(sandbox).tombstones.map(\.createOperationID) == [operationID(9)])
}

@Test
func removeIsCommittedWhenOnlyTheFinalDirectorySyncFails() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    // Intent write: file sync, directory sync. Final write: file sync, then
    // the failing directory sync.
    sandbox.fileSystem.inject(.synchronize, skip: 3)
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
    #expect(try journalSnapshot(sandbox).leases.isEmpty)
    #expect(sandbox.coordinator().currentHealth().activeLeaseCount == 0)
}

@Test
func cancelIsCommittedWhenOnlyTheDirectorySyncFails() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    _ = try beginResult(coordinator)
    sandbox.fileSystem.inject(.synchronize, skip: 1)
    #expect(try cancelOutcome(coordinator) == .active)
    #expect(coordinator.currentHealth().mode == .active)
    #expect(try journalSnapshot(sandbox).mode == .active)
}

// MARK: Directory modes

@Test
func leaseDirectoryIsExactly0700UnderARestrictiveUmask() throws {
    let sandbox = try LeaseStoreSandbox()
    // A umask that strips the owner-execute bit would leave mkdir at 0600.
    sandbox.fileSystem.simulateCreationMask(0o100)
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    for path in [sandbox.root, sandbox.leasesPath, sandbox.leasesPath + "/" + lease.leaseID.rawValue] {
        var status = stat()
        #expect(lstat(path, &status) == 0)
        #expect(status.st_mode & 0o7777 == 0o700, "\(path)")
    }
    // The helper still recognizes its own directory as owned.
    #expect(try removeOutcome(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
    #expect(!sandbox.leaseDirectoryExists(lease.leaseID))
}
