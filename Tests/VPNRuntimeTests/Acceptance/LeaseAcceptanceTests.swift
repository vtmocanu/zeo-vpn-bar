import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// Brief D5 (lease per attempt, write-ahead intent, recovery by operation ID)
/// and D3 (no adapter installed).
@Suite("Acceptance: helper leases", .timeLimit(.minutes(1)))
struct LeaseAcceptanceTests {
    private static func ref(_ op: OperationID) -> OperationReference {
        OperationReference(rawValue: op.rawValue)!
    }

    private static func creates(_ calls: [Acceptance.Helper.Call]) -> [OperationID] {
        calls.compactMap { if case .create(_, let op) = $0 { return op } else { return nil } }
    }

    private static func recovers(_ calls: [Acceptance.Helper.Call]) -> [OperationID] {
        calls.compactMap { if case .recover(_, let op) = $0 { return op } else { return nil } }
    }

    private static func removes(_ calls: [Acceptance.Helper.Call]) -> [LeaseID] {
        calls.compactMap { if case .remove(_, let lease) = $0 { return lease } else { return nil } }
    }

    @Test("the lease intent is durable on disk before the create reaches the helper")
    func intentIsWrittenAheadOfCreate() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let parked = Acceptance.Latch()
        world.helper.scriptCreate(.parked(parked))

        // connect() returns only after the create does, so it runs detached.
        _ = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { parked.arrived == 1 })
        let op = try #require(Self.creates(world.helper.calls).first)

        // A separate store reading the files proves the record is on disk, not
        // only in the coordinator's memory.
        let disk = try await world.diskStore()
        #expect(try await disk.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))])
    }

    @Test("crash with a create in flight: a restarted coordinator recovers the intent by operation ID")
    func restartRecoversInFlightCreate() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let parked = Acceptance.Latch()
        world.helper.scriptCreate(.parked(parked))
        // connect() returns only after the create does, so it runs detached.
        _ = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { parked.arrived == 1 })
        let op = try #require(Self.creates(world.helper.calls).first)

        // The first coordinator is abandoned mid-create, like a crashed app.
        let next = try await world.restarted()
        try await next.coordinator.resumeCleanup()

        #expect(Self.recovers(next.helper.calls(for: Acceptance.idA)) == [op])
        #expect(try await next.store.leaseIntents().isEmpty)
        #expect(try await next.store.profile(id: Acceptance.idA) != nil)
        #expect(await next.state(Acceptance.idA) == .disconnected)
    }

    @Test("crash after the intent record but before the create was sent: restart recovers it and keeps the profile")
    func restartRecoversIntentWhoseCreateNeverSent() async throws {
        let world = try await Acceptance.World.make()
        let op = OperationID()
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))

        let next = try await world.restarted()
        try await next.coordinator.resumeCleanup()

        #expect(next.helper.calls == [.recover(Acceptance.idA, op)])
        #expect(try await next.store.leaseIntents().isEmpty)
        #expect(try await next.store.profiles().map(\.id).sorted { $0.rawValue < $1.rawValue } == [Acceptance.idA, Acceptance.idB])
    }

    @Test("a failed startup recovery keeps the intent for a later explicit retry")
    func failedStartupRecoveryKeepsIntent() async throws {
        let world = try await Acceptance.World.make()
        let op = OperationID()
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))
        world.helper.scriptRecover(.fail(.unavailable))

        let next = try await world.restarted()
        _ = await Acceptance.runtimeError { try await next.coordinator.resumeCleanup() }

        #expect(Self.recovers(next.helper.calls) == [op])
        #expect(try await next.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))])
    }

    @Test("a lost create reply is recovered by its operation ID, then retried once with a fresh ID")
    func lostCreateReplyIsRecoveredThenRetried() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        world.helper.scriptCreate(.appliedButReplyLost)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        let session = try #require(await world.startedSession(a))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })

        let ops = Self.creates(world.helper.calls)
        #expect(ops.count == 2)
        #expect(Set(ops).count == 2)
        #expect(Self.recovers(world.helper.calls) == [ops[0]])
        let firstRecover = try #require(world.helper.calls.firstIndex(of: .recover(Acceptance.idA, ops[0])))
        let secondCreate = try #require(world.helper.calls.firstIndex(of: .create(Acceptance.idA, ops[1])))
        #expect(firstRecover < secondCreate)
        #expect(try await world.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(ops[1]))])
        #expect(world.helper.liveLeases.keys.sorted { $0.rawValue < $1.rawValue } == [ops[1]])
    }

    @Test("alreadyCreated (capability lost) is recovered, then retried with a fresh ID")
    func alreadyCreatedIsRecoveredThenRetried() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        world.helper.scriptCreate(.alreadyCreated)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        _ = try #require(await world.startedSession(a))
        let ops = Self.creates(world.helper.calls)
        #expect(ops.count == 2)
        #expect(Set(ops).count == 2)
        #expect(Self.recovers(world.helper.calls) == [ops[0]])
    }

    @Test("a second lost reply fails the attempt as helper denied without starting the engine")
    func repeatedLostReplyFailsHelperDenied() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        world.helper.scriptCreate(.fail(.unavailable), .fail(.unavailable))

        _ = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.helperDenied(.helper(.unavailable))) })
        #expect(Self.creates(world.helper.calls).count == 2)
        #expect(world.engine.sessions.allSatisfy { $0.startCount == 0 })
    }

    @Test("a create conflict fails helper denied with that code and never starts the engine")
    func createConflictFails() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        world.helper.scriptCreate(.fail(.protocolError(.conflict)))

        _ = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.helperDenied(.helper(.protocolError(.conflict)))) })
        #expect(Self.creates(world.helper.calls).count == 1)
        #expect(world.engine.sessions.allSatisfy { $0.startCount == 0 })
    }

    // With the ledger itself unreadable there is nothing of the profile's own
    // to recover first, so this fixture makes no helper call at all.
    @Test("an intent that cannot be recorded (ledger unreadable) fails the attempt with no helper call")
    func unrecordableIntentNeverCallsHelper() async throws {
        let world = try await Acceptance.World.make(beforeLoad: { directory in
            try Data("{ not a manifest".utf8).write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let before = try Data(contentsOf: world.manifestFile)

        _ = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.helperDenied(.leaseIntentNotRecorded)) })
        #expect(world.helper.calls.isEmpty)
        #expect(world.engine.sessions.allSatisfy { $0.startCount == 0 })
        #expect(try Data(contentsOf: world.manifestFile) == before)
    }

    @Test("an intent that cannot be recorded fails before any create; only the profile's own leftover is recovered")
    func unrecordableIntentSendsNoCreate() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let leftover = OperationID()
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(leftover))
        try world.blockWrites(to: "cleanup-manifest.json")

        _ = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.helperDenied(.leaseIntentNotRecorded)) })
        #expect(world.helper.calls == [.recover(Acceptance.idA, leftover)])
        #expect(world.engine.sessions.allSatisfy { $0.startCount == 0 })
        try world.unblockWrites(to: "cleanup-manifest.json")
    }

    @Test("cancelling during the create await removes the just-created lease immediately")
    func cancelDuringCreateRemovesLease() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let parked = Acceptance.Latch()
        world.helper.scriptCreate(.parked(parked))

        // connect() returns only after the create does, so it runs detached.
        let connecting = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { parked.arrived == 1 })
        let cancelling = Task { await world.coordinator.disconnect(profileID: Acceptance.idA) }
        // The cancel must land while the create is still parked.
        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.userCancelled) })
        parked.open()
        await cancelling.value
        _ = try? await connecting.value

        #expect(await Acceptance.eventually { world.helper.liveLeases.isEmpty })
        // D5.4: the returned capability is used for an immediate remove.
        #expect(Self.removes(world.helper.calls).count == 1)
        #expect(await Acceptance.eventually { (try? await world.store.leaseIntents().isEmpty) == true })
        #expect(world.engine.sessions.allSatisfy { $0.startCount == 0 })
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))
    }

    @Test("remove answering notFound (helper restarted) falls back to recover by operation ID")
    func notFoundOnRemoveRecovers() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        let op = try #require(Self.creates(world.helper.calls).first)
        world.helper.scriptRemove(.fail(.protocolError(.notFound)))

        await world.coordinator.disconnect(profileID: Acceptance.idA)

        #expect(Self.removes(world.helper.calls).count == 1)
        #expect(Self.recovers(world.helper.calls) == [op])
        #expect(await world.state(Acceptance.idA) == .disconnected)
        #expect(try await world.store.leaseIntents().isEmpty)
    }

    @Test("quiescing on release leaves retryable cleanup pending with the intent kept; explicit retry clears it")
    func quiescingReleaseIsRetryable() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        let op = try #require(Self.creates(world.helper.calls).first)
        world.helper.scriptRemove(.fail(.protocolError(.quiescing)))

        await world.coordinator.disconnect(profileID: Acceptance.idA)

        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .leaseRelease)
        #expect(summary.retryable)
        #expect(summary.failures.contains(.helper(.quiescing)))
        #expect(try await world.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))])
        // No automatic retry loop.
        let callsAfterFailure = world.helper.calls.count
        #expect(await Acceptance.holds { world.helper.calls.count == callsAfterFailure })

        try await world.coordinator.retryCleanup(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .disconnected })
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(world.helper.liveLeases.isEmpty)
    }

    @Test("conflict on release is non-retryable cleanup pending with the intent kept")
    func conflictReleaseIsNotRetryable() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        world.helper.scriptRemove(.fail(.protocolError(.conflict)))

        await world.coordinator.disconnect(profileID: Acceptance.idA)

        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .leaseRelease)
        #expect(!summary.retryable)
        #expect(summary.failures.contains(.helper(.conflict)))
        #expect(!(try await world.store.leaseIntents().isEmpty))
    }

    @Test("with no adapter installed, connect reports backendNotInstalled before any store or helper call")
    func noAdapterInstalled() async throws {
        let world = try await Acceptance.World.make(installEngine: false)
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count

        #expect(try await world.coordinator.availability(profileID: Acceptance.idA) == .backendNotInstalled(.openConnect))
        #expect(try await world.coordinator.credentialSlots(profileID: Acceptance.idA).isEmpty)
        let refused = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(refused == .runtime(.backendNotInstalled(.openConnect)))
        #expect(world.backend.operations.count == seeded)
        #expect(world.helper.calls.isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(await world.state(Acceptance.idA) == .disconnected)
    }

    @Test("an adapter for one backend does not serve a profile of another backend")
    func adapterIsPerBackend() async throws {
        let other = Acceptance.profile(ProfileID(), "Profile C", host: "vpn-c.example.org", backend: .openVPN)
        let world = try await Acceptance.World.make(profiles: [Acceptance.profileA, other])
        #expect(try await world.coordinator.availability(profileID: Acceptance.idA) == .available)
        #expect(try await world.coordinator.availability(profileID: other.id) == .backendNotInstalled(.openVPN))
        #expect(try await world.coordinator.credentialSlots(profileID: Acceptance.idA).map(\.id) == [Acceptance.loginPassword])
        let refused = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: other.id) }
        #expect(refused == .runtime(.backendNotInstalled(.openVPN)))
        let unknown = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: ProfileID()) }
        #expect(unknown == .runtime(.profileNotFound))
        #expect(world.helper.calls.isEmpty)
    }
}
