import CredentialStore
import Foundation
import Testing
import VPNCore
import VPNRuntime

/// PRD journeys "Wait for Keychain access", "Replace an expired credential",
/// and "Remember a credential", driven through the runtime.
@Suite("Acceptance: credential journeys", .timeLimit(.minutes(1)))
struct CredentialJourneyAcceptanceTests {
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

    // MARK: Wait for Keychain access

    @Test("a locked Keychain pauses in waitingForCredentialAccess: no prompt, no write, no helper, no deadline")
    func lockedKeychainWaitsWithoutSideEffects() async throws {
        let world = try await Acceptance.World.make(timeouts: RuntimeTimeouts(connect: .seconds(1), disconnect: .seconds(1)))
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count
        world.engine.register(Acceptance.savedA, for: Acceptance.idA, slot: Acceptance.loginPassword)
        world.backend.setReadLocked(true)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForCredentialAccess(a) })
        world.clock.advance(by: .seconds(600))
        #expect(await Acceptance.holds { await world.state(Acceptance.idA) == .waitingForCredentialAccess(a) })

        #expect(!world.log.states(Acceptance.idA).contains { if case .waitingForAuthentication = $0 { return true } else { return false } })
        #expect(!world.log.states(Acceptance.idA).contains(.failed(.authenticationRejected)))
        #expect(world.writes(after: seeded).isEmpty)
        #expect(world.helper.calls.isEmpty)
        #expect(world.engine.sessions.allSatisfy { $0.startCount == 0 })

        // Still locked: an explicit retry keeps waiting.
        try await world.coordinator.retryCredentialAccess(profileID: Acceptance.idA, attemptID: a)
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForCredentialAccess(a) })

        world.backend.setReadLocked(false)
        try await world.coordinator.retryCredentialAccess(profileID: Acceptance.idA, attemptID: a)
        let session = try #require(await world.startedSession(a))
        #expect(session.receivedSlots[Acceptance.loginPassword] == .init(matchesOwn: true, matchesForeign: false))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
        #expect(world.writes(after: seeded).isEmpty)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
    }

    @Test("cancelling while locked is a user cancellation and leaves the saved item untouched")
    func cancelWhileLocked() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count
        world.backend.setReadLocked(true)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForCredentialAccess(a) })
        await world.coordinator.disconnect(profileID: Acceptance.idA)

        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))
        #expect(world.writes(after: seeded).isEmpty)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
        let stale = await Acceptance.runtimeError {
            try await world.coordinator.retryCredentialAccess(profileID: Acceptance.idA, attemptID: a)
        }
        #expect(stale == .runtime(.staleAttempt))
    }

    // MARK: Replace an expired credential

    @Test("rejection ends the attempt without deleting; the replacement commits only on the next attempt's own success")
    func replaceAfterRejection() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let seeded = world.backend.operations.count

        let a1 = try await world.coordinator.connect(profileID: Acceptance.idA)
        let first = try #require(await world.startedSession(a1))
        first.emit(.authenticationRejected)
        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.authenticationRejected) })
        #expect(world.writes(after: seeded).isEmpty)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)

        let a2 = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForAuthentication(a2, .credentials([Acceptance.loginPassword])) })
        world.engine.register(Acceptance.replacementA, for: Acceptance.idA, slot: Acceptance.loginPassword)
        try await submit(world, a2, Acceptance.replacementA, remember: true)
        let second = try #require(await world.startedSession(a2))
        #expect(second.receivedSlots[Acceptance.loginPassword]?.matchesOwn == true)

        // Unrelated or stale success events cannot commit it.
        second.inject(EngineEvent(attemptID: a1, kind: .authenticated))
        second.inject(EngineEvent(attemptID: AttemptID(), kind: .authenticated))
        #expect(await Acceptance.holds { world.stored(Acceptance.idA) == Acceptance.savedA })
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword, binding: world.binding(Acceptance.idA))
            == .pendingReplacement)

        second.emit(.authenticated)
        second.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a2) })
        #expect(world.stored(Acceptance.idA) == Acceptance.replacementA)
        #expect(world.writes(after: seeded) == [.update(account: world.key(Acceptance.idA).account)])
    }

    @Test("a persistence failure after success connects with a warning, keeps the old value, and retry saves")
    func persistenceWarningThenRetry() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a, Acceptance.replacementA, remember: true)
        let session = try #require(await world.startedSession(a))
        world.backend.setWriteFailure(-25308)
        session.emit(.authenticated)
        session.emit(.connected)

        #expect(await world.reach(Acceptance.idA) {
            $0 == .connectedWithPersistenceWarning(a, slots: [Acceptance.loginPassword: -25308])
        })
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
        #expect(!world.log.states(Acceptance.idA).contains { $0.accIsFailed })

        world.backend.setWriteFailure(nil)
        try await world.coordinator.retryCredentialPersistence(profileID: Acceptance.idA, attemptID: a)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
        #expect(world.stored(Acceptance.idA) == Acceptance.replacementA)
        #expect(!world.backend.operations.contains(.delete(account: world.key(Acceptance.idA).account)))
    }

    @Test("disconnecting under a persistence warning discards the candidate and keeps the previous value")
    func disconnectUnderWarningDiscardsCandidate() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let a = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a, Acceptance.replacementA, remember: true)
        let session = try #require(await world.startedSession(a))
        world.backend.setWriteFailure(-25308)
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connectedWithPersistenceWarning(a, slots: [Acceptance.loginPassword: -25308]) })

        await world.coordinator.disconnect(profileID: Acceptance.idA)
        world.backend.setWriteFailure(nil)

        #expect(await world.state(Acceptance.idA) == .disconnected)
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword, binding: world.binding(Acceptance.idA)) == .saved)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
        let retry = await Acceptance.runtimeError {
            try await world.coordinator.retryCredentialPersistence(profileID: Acceptance.idA, attemptID: a)
        }
        #expect(retry == .runtime(.staleAttempt))
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)
    }

    // MARK: Remember a credential

    @Test("remember off keeps the value in memory for this attempt only")
    func rememberOffIsMemoryOnly() async throws {
        let world = try await Acceptance.World.make()
        world.engine.register(Acceptance.replacementA, for: Acceptance.idA, slot: Acceptance.loginPassword)
        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        try await submit(world, a, Acceptance.replacementA, remember: false)
        let session = try #require(await world.startedSession(a))
        #expect(session.receivedSlots[Acceptance.loginPassword]?.matchesOwn == true)
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
        await world.coordinator.disconnect(profileID: Acceptance.idA)

        #expect(world.backend.itemCount == 0)
        #expect(world.writes().isEmpty)
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword, binding: world.binding(Acceptance.idA)) == .absent)
    }

    @Test("remembering a forbidden slot is refused and nothing is staged or written")
    func forbiddenSlotCannotBeRemembered() async throws {
        let engine = Acceptance.Engine(descriptors: [Acceptance.descriptor(Acceptance.loginPassword, policy: .forbidden)])
        let world = try await Acceptance.World.make(engine: engine)
        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })

        let refused = await Acceptance.runtimeError { try await submit(world, a, Acceptance.replacementA, remember: true) }
        #expect(refused == .runtime(.persistenceForbidden))
        #expect(await world.state(Acceptance.idA) == .waitingForAuthentication(a, .credentials([Acceptance.loginPassword])))
        #expect(try await world.credentials.currentState(profileID: Acceptance.idA, slotID: Acceptance.loginPassword, binding: world.binding(Acceptance.idA)) == .absent)
        #expect(world.writes().isEmpty)
    }

    @Test("an engine challenge waits for the engine, not for a credential prompt")
    func engineChallengeIsNotACredentialPrompt() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        let session = try #require(await world.startedSession(a))
        session.emit(.authenticationChallenge(GatewayAuthFormFixture.challenge))
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForAuthentication(a, .engineChallenge(GatewayAuthFormFixture.challenge)) })
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
    }
}
