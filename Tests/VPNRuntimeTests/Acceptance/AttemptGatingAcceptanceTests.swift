import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime

/// PRD "Carry attempt ID through every asynchronous event and ignore stale
/// events", journey "Replace an expired credential" (only a matching success may
/// commit), and brief D1 reentrancy rule / D12 T1-T3.
@Suite("Acceptance: attempt gating and stale events")
struct AttemptGatingAcceptanceTests {
    private static func isCommitWrite(_ op: InMemoryCredentialBackend.Operation) -> Bool {
        switch op {
        case .add, .update: return true
        default: return false
        }
    }

    private func submit(
        _ world: Acceptance.World,
        _ attempt: AttemptID,
        _ bytes: [UInt8],
        slot: CredentialSlotID = Acceptance.loginPassword,
        remember: Bool
    ) async throws {
        try await world.coordinator.submitCredential(
            profileID: Acceptance.idA,
            attemptID: attempt,
            slotID: slot,
            secret: SecretBytes(copying: bytes),
            remember: remember
        )
    }

    @Test("a cancelled attempt's event on the new attempt's stream is ignored and does not commit")
    func staleEventAfterReconnectIsIgnored() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let a1 = try await world.coordinator.connect(profileID: Acceptance.idA)
        _ = try #require(await world.startedSession(a1))
        await world.coordinator.disconnect(profileID: Acceptance.idA)
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))

        let a2 = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a2, Acceptance.replacementA, remember: true)
        let session2 = try #require(await world.startedSession(a2))
        let before = await world.state(Acceptance.idA)
        let mark = world.backend.operations.count

        session2.inject(EngineEvent(attemptID: a1, kind: .authenticated))
        session2.inject(EngineEvent(attemptID: a1, kind: .connected))

        #expect(await Acceptance.holds { await world.state(Acceptance.idA) == before })
        #expect(world.writes(after: mark).filter(Self.isCommitWrite).isEmpty)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)

        // The current attempt's own success still commits, as an update in place.
        session2.emit(.authenticated)
        session2.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a2) })
        #expect(world.stored(Acceptance.idA) == Acceptance.replacementA)
        #expect(world.writes(after: mark) == [.update(account: world.key(Acceptance.idA).account)])
    }

    @Test("T1: authenticated for a cancelled attempt, before its teardown finishes, never commits")
    func authenticatedDuringCancelDoesNotCommit() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count
        let stopLatch = Acceptance.Latch()
        world.engine.parkStops(on: stopLatch)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a, Acceptance.replacementA, remember: true)
        let session = try #require(await world.startedSession(a))

        let cancelling = Task { await world.coordinator.disconnect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { stopLatch.arrived == 1 })

        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await Acceptance.holds(for: .milliseconds(300)) {
            world.stored(Acceptance.idA) == Acceptance.savedA
        })

        stopLatch.open()
        await cancelling.value
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
        #expect(world.writes(after: seeded).filter(Self.isCommitWrite).isEmpty)
    }

    @Test("T2: cancelling discards the staged replacement; the saved value stays the saved state")
    func cancelDiscardsStagedCandidate() async throws {
        let engine = Acceptance.Engine(descriptors: [
            Acceptance.descriptor(Acceptance.loginPassword),
            Acceptance.descriptor(Acceptance.certificatePassphrase),
        ])
        let world = try await Acceptance.World.make(engine: engine)
        try await world.seed(Acceptance.savedA, Acceptance.idA)

        // Login is prompted (replace), the passphrase is unsaved: after one
        // submit the attempt still waits, holding a staged candidate.
        let a = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a, Acceptance.replacementA, remember: true)
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword)
            == .pendingReplacement)

        await world.coordinator.disconnect(profileID: Acceptance.idA)

        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword) == .saved)
        let late = await world.credentials.commitOnAuthenticationSuccess(
            profileID: Acceptance.idA, slotID: Acceptance.loginPassword, attemptID: a
        )
        #expect(late == .noCandidate)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
        #expect(world.helper.calls.isEmpty)
    }

    @Test("T3: deleting mid-attempt gates new work, and a late success never resurrects a credential")
    func deleteDuringAttemptIsGated() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count
        let stopLatch = Acceptance.Latch()
        world.engine.parkStops(on: stopLatch)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a, Acceptance.replacementA, remember: true)
        let session = try #require(await world.startedSession(a))

        let deleting = Task { try await world.coordinator.deleteProfile(id: Acceptance.idA) }
        #expect(await Acceptance.eventually { stopLatch.arrived == 1 })

        let reconnect = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(reconnect == .runtime(.profileDeletionInProgress))
        let resubmit = await Acceptance.runtimeError {
            try await submit(world, a, Acceptance.replacementA, remember: true)
        }
        #expect(resubmit == .runtime(.profileDeletionInProgress) || resubmit == .runtime(.staleAttempt))
        session.emit(.authenticated)

        stopLatch.open()
        try await deleting.value
        session.emit(.authenticated)
        session.emit(.connected)

        #expect(await Acceptance.holds { world.backend.itemCount == 0 })
        #expect(world.writes(after: seeded).filter(Self.isCommitWrite).isEmpty)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.store.profile(id: Acceptance.idA) == nil)
        let afterDelete = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(afterDelete == .runtime(.profileNotFound))
    }

    @Test("an event carrying A's attempt pushed through B's session changes neither profile")
    func crossProfileEventIsNotRouted() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        let b = try await world.coordinator.connect(profileID: Acceptance.idB)
        let sessionA = try #require(await world.startedSession(a))
        let sessionB = try #require(await world.startedSession(b))
        let beforeA = await world.state(Acceptance.idA)
        let beforeB = await world.state(Acceptance.idB)

        sessionB.inject(EngineEvent(attemptID: a, kind: .authenticated))
        sessionB.inject(EngineEvent(attemptID: a, kind: .connected))
        sessionB.inject(EngineEvent(attemptID: a, kind: .exited(status: 9)))

        #expect(await Acceptance.holds {
            let stateA = await world.state(Acceptance.idA)
            let stateB = await world.state(Acceptance.idB)
            return stateA == beforeA && stateB == beforeB
        })
        #expect(world.helper.calls.filter { if case .remove = $0 { return true } else { return false } }.isEmpty)

        sessionA.emit(.authenticated)
        sessionA.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
        #expect(await world.state(Acceptance.idB) == beforeB)
    }

    @Test("submit is refused for a stale attempt, an unprompted slot, and a phase that is not waiting")
    func submitIsGatedByAttemptSlotAndPhase() async throws {
        let world = try await Acceptance.World.make()
        let a1 = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        await world.coordinator.disconnect(profileID: Acceptance.idA)
        let a2 = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForAuthentication(a2, .credentials([Acceptance.loginPassword])) })

        let stale = await Acceptance.runtimeError { try await submit(world, a1, Acceptance.replacementA, remember: true) }
        #expect(stale == .runtime(.staleAttempt))
        let unprompted = await Acceptance.runtimeError {
            try await submit(world, a2, Acceptance.replacementA, slot: Acceptance.privateKeyPassphrase, remember: false)
        }
        #expect(unprompted == .runtime(.unexpectedSlot))
        #expect(await world.state(Acceptance.idA) == .waitingForAuthentication(a2, .credentials([Acceptance.loginPassword])))
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword) == .absent)

        try await submit(world, a2, Acceptance.replacementA, remember: false)
        let session = try #require(await world.startedSession(a2))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a2) })

        let late = await Acceptance.runtimeError { try await submit(world, a2, Acceptance.savedA, remember: true) }
        #expect(late == .runtime(.invalidPhase))
        #expect(world.backend.itemCount == 0)
    }

    @Test("a connected event while disconnecting does not resurrect the connection")
    func phaseInvalidEventIsIgnored() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let stopLatch = Acceptance.Latch()
        world.engine.parkStops(on: stopLatch)
        let (a, session) = try await world.connectFully(Acceptance.idA)
        let live = try #require(session)

        let stopping = Task { await world.coordinator.disconnect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { stopLatch.arrived == 1 })
        live.emit(.connected)
        live.emit(.authenticated)
        #expect(await Acceptance.holds { await world.state(Acceptance.idA) != .connected(a) })

        stopLatch.open()
        await stopping.value
        #expect(await world.state(Acceptance.idA) == .disconnected)
    }
}
