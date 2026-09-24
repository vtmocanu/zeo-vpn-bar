import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Test
func unregisterWithNoLeasesIsComplete() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let result = try beginResult(coordinator)
    #expect(result.outcome == .complete)
    #expect(result.leases.isEmpty)
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
    #expect(try journalSnapshot(sandbox).mode == .quiescing)
}

@Test
func unregisterRemovesActiveLeasesAcrossProfiles() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let first = try createLease(coordinator, profileA, operationID(1))
    let second = try createLease(coordinator, profileB, operationID(2))

    let result = try beginResult(coordinator)
    #expect(result.outcome == .complete)
    #expect(Set(result.leases.map(\.leaseID)) == [first.leaseID, second.leaseID])
    #expect(result.leases.allSatisfy { $0.outcome == .removed })
    #expect(sandbox.leaseDirectoryNames().isEmpty)
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
}

@Test
func unregisterRejectsLaterCreateUntilCancelled() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    _ = try beginResult(coordinator)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))) == .quiescing)

    // Idempotent begin and cancel.
    #expect(try beginResult(coordinator).outcome == .complete)
    #expect(try cancelOutcome(coordinator) == .active)
    #expect(try cancelOutcome(coordinator) == .alreadyActive)
    _ = try createLease(coordinator, profileA, operationID(1))
}

@Test
func unregisterRecoversStaleLeasesAfterRestart() throws {
    let sandbox = try LeaseStoreSandbox()
    let lease = try createLease(sandbox.coordinator(), profileA, operationID(1))

    // The capability is lost with the restart; unregister still cleans up.
    let restarted = sandbox.coordinator()
    let result = try beginResult(restarted)
    #expect(result.outcome == .complete)
    #expect(result.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .removed)])
    #expect(!sandbox.leaseDirectoryExists(lease.leaseID))
}

@Test
func unregisterWithLostCapabilityRemovesLease() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    // Created, but the reply with the capability never reached the app.
    _ = send(coordinator, .leaseCreate, createPayload(profileA, operationID(1)))
    let result = try beginResult(coordinator)
    #expect(result.outcome == .complete)
    #expect(result.leases.count == 1)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
}

@Test
func injectedCleanupFailureIsPartialThenRetryCompletes() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let first = try createLease(coordinator, profileA, operationID(1))
    let second = try createLease(coordinator, profileB, operationID(2))

    sandbox.fileSystem.inject(.removeDirectory)
    let partial = try beginResult(coordinator)
    #expect(partial.outcome == .partial)
    let failed = partial.leases.filter { $0.outcome == .failed(.cleanupFailed) }
    #expect(failed.count == 1)
    #expect(partial.leases.count == 2)

    // Visible, retryable partial state: helper stays quiesced and counts the
    // cleanup-pending lease.
    let health = coordinator.currentHealth()
    #expect(health.mode == .quiescing)
    #expect(health.activeLeaseCount == 1)
    let pending = [first, second].first { $0.leaseID == failed.first?.leaseID }!
    let pendingProfile = pending.leaseID == first.leaseID ? profileA : profileB
    #expect(try queryState(coordinator, pendingProfile, pending) == .cleanupPending)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(3)))) == .quiescing)

    let retry = try beginResult(coordinator)
    #expect(retry.outcome == .complete)
    #expect(retry.leases == [LeaseCleanupResult(leaseID: pending.leaseID, outcome: .removed)])
    #expect(coordinator.currentHealth().activeLeaseCount == 0)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
}

@Test
func nonEmptyLeaseDirectoryIsCleanupFailedNeverRecursive() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    let inner = sandbox.leasesPath + "/" + lease.leaseID.rawValue + "/keep"
    try Data("x".utf8).write(to: URL(fileURLWithPath: inner))

    let partial = try beginResult(coordinator)
    #expect(partial.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .failed(.cleanupFailed))])
    #expect(FileManager.default.fileExists(atPath: inner))

    #expect(unlink(inner) == 0)
    #expect(try beginResult(coordinator).outcome == .complete)
}

@Test
func orphanLeaseDirectoryIsReportedNeverRemoved() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    let orphan = syntheticLeaseID(42)
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + orphan.rawValue)

    let result = try beginResult(coordinator)
    #expect(result.outcome == .partial)
    #expect(result.leases.first == LeaseCleanupResult(leaseID: orphan, outcome: .failed(.ownershipMismatch)))
    #expect(result.leases.contains(LeaseCleanupResult(leaseID: lease.leaseID, outcome: .removed)))
    #expect(sandbox.leaseDirectoryExists(orphan))
}

@Test
func unregisterPersistFailureStaysQuiescedAndCleansNothing() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    sandbox.fileSystem.inject(.rename)
    #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(errorCode(send(coordinator, .leaseCreate, createPayload(profileA, operationID(2)))) == .quiescing)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))
    #expect(try journalSnapshot(sandbox).mode == .active)

    // Positive control: the retry persists and cleans.
    #expect(try beginResult(coordinator).outcome == .complete)
    #expect(try journalSnapshot(sandbox).mode == .quiescing)
}

@Test
func cancelPersistFailureStaysQuiesced() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    _ = try beginResult(coordinator)
    sandbox.fileSystem.inject(.synchronize)
    #expect(errorCode(send(coordinator, .lifecycleCancelUnregister, cancelPayload())) == .internalFailure)
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(try cancelOutcome(coordinator) == .active)
}

@Test
func concurrentBeginAndCancelSerialize() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    for n in 0..<8 {
        _ = try createLease(coordinator, n.isMultiple(of: 2) ? profileA : profileB, operationID(n))
    }

    let collected = ResponseCollector()
    DispatchQueue.concurrentPerform(iterations: 32) { index in
        let isBegin = index.isMultiple(of: 2)
        let body = isBegin
            ? send(coordinator, .lifecycleBeginUnregister, beginPayload(index))
            : send(coordinator, .lifecycleCancelUnregister, cancelPayload(index))
        collected.append(isBegin, body)
    }
    let bodies = collected.values

    // Every call returned a well-formed success, every lease was removed
    // exactly once overall, and in-memory state equals the durable journal.
    var removedCount = 0
    for (isBegin, body) in bodies {
        let result = try successResult(body)
        if isBegin {
            let begin = try ResultPayloadDecoders.decodeBeginUnregister(result)
            #expect(begin.outcome == .complete)
            removedCount += begin.leases.filter { $0.outcome == .removed }.count
        } else {
            _ = try ResultPayloadDecoders.decodeCancelUnregister(result)
        }
    }
    #expect(removedCount == 8)
    #expect(sandbox.leaseDirectoryNames().isEmpty)
    let journal = try journalSnapshot(sandbox)
    #expect(journal.leases.isEmpty)
    let expectedMode: HelperMode = journal.mode == .active ? .active : .quiescing
    #expect(coordinator.currentHealth().mode == expectedMode)
    #expect(sandbox.coordinator().currentHealth().mode == expectedMode)
}

private final class ResponseCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [(Bool, ResponseBody)] = []

    func append(_ isBegin: Bool, _ body: ResponseBody) {
        lock.lock()
        defer { lock.unlock() }
        storage.append((isBegin, body))
    }

    var values: [(Bool, ResponseBody)] {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

@Test
func unregisterIntentFailureLeavesLeaseActiveAndReportsCleanupFailed() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))

    // The first write (quiescing) succeeds; the lease's intent write fails.
    sandbox.fileSystem.inject(.createFile, skip: 1)
    let partial = try beginResult(coordinator)
    #expect(partial.outcome == .partial)
    #expect(partial.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .failed(.cleanupFailed))])
    #expect(try queryState(coordinator, profileA, lease) == .active)
    #expect(try journalSnapshot(sandbox).leases.first?.phase == .active)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))

    // The retry re-attempts it.
    #expect(try beginResult(coordinator).outcome == .complete)
    #expect(!sandbox.leaseDirectoryExists(lease.leaseID))
}

@Test
func nonLeaseEntryInLeasesBlocksUnregister() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let lease = try createLease(coordinator, profileA, operationID(1))
    try sandbox.makePrivateDirectory(sandbox.leasesPath + "/not-a-lease")

    // Never complete while unaccounted state exists, and clean nothing.
    #expect(errorCode(send(coordinator, .lifecycleBeginUnregister, beginPayload())) == .internalFailure)
    #expect(coordinator.currentHealth().mode == .quiescing)
    #expect(sandbox.leaseDirectoryExists(lease.leaseID))
    #expect(sandbox.leaseDirectoryNames().contains("not-a-lease"))

    // Positive control: once the entry is gone, unregister completes.
    #expect(rmdir(sandbox.leasesPath + "/not-a-lease") == 0)
    let result = try beginResult(coordinator)
    #expect(result.outcome == .complete)
    #expect(result.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .removed)])
}
