import Darwin
import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedIPCCodec
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNHelperCore

/// The service seam, faked: it runs the same permission gate the live seam
/// runs before the platform call, and records every call it gets.
final class RecordingServiceSeam: HelperServiceUnregistering, @unchecked Sendable {
    struct Call: Equatable {
        let outcome: BeginUnregisterOutcome
        let failedLeaseCount: Int
        let mode: HelperMode
        let activeLeaseCount: UInt16
    }

    private let lock = NSLock()
    private var log: [Call] = []

    var calls: [Call] { lock.withLock { log } }

    func unregisterService(after result: BeginUnregisterResult, health: HealthResult) async throws {
        let failed = result.leases.filter {
            if case .failed = $0.outcome { true } else { false }
        }.count
        lock.withLock {
            log.append(Call(outcome: result.outcome, failedLeaseCount: failed, mode: health.mode, activeLeaseCount: health.activeLeaseCount))
        }
        try HelperUnregistration.requirePermission(result: result, health: health)
    }
}

/// Counts hook invocations so a test can prove a step did or did not run.
final class HookCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var drains = 0
    private var statusReads = 0

    var drainCount: Int { lock.withLock { drains } }
    var statusReadCount: Int { lock.withLock { statusReads } }

    func drained() { lock.withLock { drains += 1 } }
    func statusRead() { lock.withLock { statusReads += 1 } }
}

extension RuntimeStack {
    /// The app's drain as the removal contract describes it: resume cleanup
    /// when the manifest is ready (the app's `resumeCleanupIfReady`), then
    /// read the lease-intent ledger; an unreadable ledger is outstanding.
    /// `beforeDrain` lets a test break the helper for the drain only.
    func removalHooks(
        counter: HookCounter = HookCounter(),
        beforeDrain: @escaping @Sendable () -> Void = {},
        afterDrain: @escaping @Sendable () -> Void = {}
    ) -> HelperRemovalHooks {
        let coordinator = self.coordinator
        let profileStore = self.profileStore
        return HelperRemovalHooks(
            drainLedger: {
                counter.drained()
                beforeDrain()
                if await profileStore.manifestState == .ready {
                    try? await coordinator.resumeCleanup()
                }
                afterDrain()
                guard let intents = try? await profileStore.leaseIntents() else { return .outstanding }
                return intents.isEmpty ? .empty : .outstanding
            },
            afterServiceCall: { counter.statusRead() }
        )
    }

    /// Connects `profileID`, then disconnects it while the helper is
    /// unreachable, leaving its lease live in the helper and its intent in
    /// the app's ledger.
    func strandLease(_ profileID: ProfileID) async throws {
        _ = try await connectToConnected(profileID)
        sandbox.isTransportDown = true
        await coordinator.disconnect(profileID: profileID)
        sandbox.isTransportDown = false
        guard case .cleanupPending = await coordinator.state(of: profileID) else {
            throw IntegrationError.unexpectedResult
        }
    }
}

/// Brief D6 (i)-(v): the removal actor end to end over the real client,
/// router, and coordinator, with the app's ledger drain and a fake service
/// seam in place of `SMAppService`.
// Five minutes: (iv) journals over a thousand recovers, each fsynced. It took
// about 25 s on a development machine under the full parallel run, with or
// without Thread Sanitizer; a one-minute limit would leave little margin on a
// slower CI runner.
@Suite("Integration: helper removal", .timeLimit(.minutes(5)))
struct HelperRemovalEndToEndTests {
    private let idA = IntegrationFixtures.idA
    private let idB = IntegrationFixtures.idB

    private func pausedWithNoLeases(_ sandbox: HelperSandbox) -> Bool {
        sandbox.health.mode == .quiescing && sandbox.health.activeLeaseCount == 0
    }

    @Test("(i) the drain clears leftover intents while the helper is up, then the service is unregistered")
    func drainClearsIntentsWhileHelperIsUp() async throws {
        let stack = try await RuntimeStack.make()
        try await stack.strandLease(idA)
        try await stack.strandLease(idB)
        #expect(stack.sandbox.health.activeLeaseCount == 2)
        #expect(try await stack.profileStore.leaseIntents().count == 2)

        let seam = RecordingServiceSeam()
        let counter = HookCounter()
        let removal = HelperRemoval(lifecycle: stack.client, service: seam)
        let start = stack.sandbox.wire.exchanges.count
        let outcome = await removal.remove(ledgerPolicy: .requireEmpty, hooks: stack.removalHooks(counter: counter))

        #expect(outcome == .removed)
        #expect(try await stack.profileStore.leaseIntents().isEmpty)
        #expect(seam.calls == [.init(outcome: .complete, failedLeaseCount: 0, mode: .quiescing, activeLeaseCount: 0)])
        #expect((counter.drainCount, counter.statusReadCount) == (1, 1))
        #expect(pausedWithNoLeases(stack.sandbox))
        // Begin, then the drain's recovers (answered from the tombstones
        // begin left), then the fresh health read.
        let operations = stack.sandbox.wire.exchanges.dropFirst(start).compactMap(\.operation)
        #expect(operations == [.lifecycleBeginUnregister, .leaseRecover, .leaseRecover, .health])
        for profileID in [idA, idB] {
            #expect(await stack.coordinator.state(of: profileID) == .disconnected)
        }
    }

    @Test("(ii) a manifest in recovery stops removal as ledger-outstanding; the confirmed override proceeds")
    func manifestInRecoveryNeedsTheOverride() async throws {
        let stack = try await RuntimeStack.make(corruptManifest: true)
        #expect(await stack.profileStore.manifestState == .recovery)

        let seam = RecordingServiceSeam()
        let counter = HookCounter()
        let removal = HelperRemoval(lifecycle: stack.client, service: seam)
        let hooks = stack.removalHooks(counter: counter)

        #expect(await removal.remove(ledgerPolicy: .requireEmpty, hooks: hooks) == .ledgerOutstanding)
        #expect(seam.calls.isEmpty)
        #expect(counter.statusReadCount == 0)
        // Begin quiesced the helper; it stays paused, not removed.
        #expect(pausedWithNoLeases(stack.sandbox))

        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .removed)
        #expect(seam.calls == [.init(outcome: .complete, failedLeaseCount: 0, mode: .quiescing, activeLeaseCount: 0)])
        #expect((counter.drainCount, counter.statusReadCount) == (2, 1))
        #expect(await stack.profileStore.manifestState == .recovery)
    }

    @Test("(iii) when the drain cannot reach the helper, the intent stays outstanding and only the override reaches the service")
    func drainFailureStillReachesTheServiceOnOverride() async throws {
        let stack = try await RuntimeStack.make()
        try await stack.strandLease(idA)

        let seam = RecordingServiceSeam()
        let sandbox = stack.sandbox
        let hooks = stack.removalHooks(
            beforeDrain: { sandbox.isTransportDown = true },
            afterDrain: { sandbox.isTransportDown = false }
        )
        let removal = HelperRemoval(lifecycle: stack.client, service: seam)

        #expect(await removal.remove(ledgerPolicy: .requireEmpty, hooks: hooks) == .ledgerOutstanding)
        #expect(seam.calls.isEmpty)
        #expect(try await stack.profileStore.leaseIntents().count == 1)

        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .removed)
        #expect(seam.calls == [.init(outcome: .complete, failedLeaseCount: 0, mode: .quiescing, activeLeaseCount: 0)])
        // The override skipped only the app ledger: the intent is still owed,
        // for (iv) to heal after a reinstall.
        #expect(try await stack.profileStore.leaseIntents().count == 1)
        #expect(pausedWithNoLeases(sandbox))
    }

    /// After an override removal, a reinstalled helper (a new coordinator on
    /// the same root) comes back paused and heals the app's leftover intents:
    /// each recover answers `alreadyAbsent`, from the tombstone begin left or,
    /// once that tombstone is evicted from the bounded FIFO, as an unknown
    /// operation.
    @Test("(iv) a reinstalled helper comes back paused and heals leftover intents, including one whose tombstone was evicted", arguments: [false, true])
    func reinstallHealsLeftoverIntents(evictTombstone: Bool) async throws {
        let stack = try await RuntimeStack.make()
        try await stack.strandLease(idA)
        let sandbox = stack.sandbox
        let removal = HelperRemoval(lifecycle: stack.client, service: RecordingServiceSeam())
        let hooks = stack.removalHooks(beforeDrain: { sandbox.isTransportDown = true }, afterDrain: { sandbox.isTransportDown = false })
        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .removed)
        let intent = try #require(try await stack.profileStore.leaseIntents().first)
        let tombstonesAfterBegin = try journalTombstones(sandbox)
        #expect(tombstonesAfterBegin.contains(intent.operation.rawValue))

        if evictTombstone {
            // Fill the FIFO past its bound with unrelated recovers.
            for _ in 0..<LeaseJournalSnapshot.maximumTombstones {
                _ = try await stack.client.recoverLease(profileID: idB, operationID: OperationID())
            }
            let tombstones = try journalTombstones(sandbox)
            #expect(tombstones.count == LeaseJournalSnapshot.maximumTombstones)
            #expect(!tombstones.contains(intent.operation.rawValue))
        }

        // Reinstall: the daemon starts again over the same root.
        sandbox.restart()
        #expect(pausedWithNoLeases(sandbox))
        let start = sandbox.wire.exchanges.count
        try await stack.coordinator.resumeCleanup()

        #expect(try await stack.profileStore.leaseIntents().isEmpty)
        #expect(await stack.coordinator.state(of: idA) == .disconnected)
        // The new daemon has not negotiated: the first recover is refused,
        // the runtime negotiates once, and the retry is answered.
        let exchanges = Array(sandbox.wire.exchanges.dropFirst(start))
        #expect(exchanges.map(\.operation) == [.leaseRecover, .negotiate, .leaseRecover])
        let first = try WireEnvelopeCodec.decodeResponseFrame(try #require(exchanges.first?.response))
        guard case .failure(let refusal) = first.body else {
            Issue.record("an un-negotiated recover was served")
            return
        }
        #expect(refusal.code == .notNegotiated)
        let reply = try WireEnvelopeCodec.decodeResponseFrame(try #require(exchanges.last?.response))
        guard case .success(let result) = reply.body else {
            Issue.record("the recover was refused")
            return
        }
        #expect(try ResultPayloadDecoders.decodeLeaseRecover(result).outcome == .alreadyAbsent)
        // Still paused: resuming is the user's explicit action.
        #expect(sandbox.health.mode == .quiescing)
        #expect(try journalTombstones(sandbox).contains(intent.operation.rawValue))
    }

    @Test("(v) a degraded helper reporting paused with no leases, whose begin fails, never reaches the service", .enabled(if: geteuid() != 0))
    func degradedHelperNeverReachesTheService() async throws {
        let coordinator = HelperServiceFactory.makeLeaseCoordinator()
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        let client = try PrivilegedHelperClient(transport: InProcessTransport { router.handle($0) })
        try await client.negotiate()
        // The evidence the gate alone would accept.
        let health = try await client.health()
        #expect((health.mode, health.activeLeaseCount) == (.quiescing, 0))

        let seam = RecordingServiceSeam()
        let counter = HookCounter()
        let hooks = HelperRemovalHooks(drainLedger: { counter.drained(); return .empty }, afterServiceCall: { counter.statusRead() })
        let removal = HelperRemoval(lifecycle: client, service: seam)

        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .helperRefused(.internalFailure, attemptsRemaining: 2))
        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .helperRefused(.internalFailure, attemptsRemaining: 1))
        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .needsAttention(.retryLimitReached))
        #expect(await removal.remove(ledgerPolicy: .proceedWithOutstanding, hooks: hooks) == .needsAttention(.retryLimitReached))
        #expect(seam.calls.isEmpty)
        #expect((counter.drainCount, counter.statusReadCount) == (0, 0))
        // Resume cannot fix a degraded helper either.
        #expect(await removal.resume() == .needsManualRecovery)
    }
}

/// The create-operation IDs of the tombstones in the helper's journal.
private func journalTombstones(_ sandbox: HelperSandbox) throws -> [String] {
    let data = try #require(FileManager.default.contents(atPath: sandbox.root + "/journal.json"))
    return try LeaseJournalCodec.decode(data).tombstones.map(\.createOperationID.rawValue)
}
