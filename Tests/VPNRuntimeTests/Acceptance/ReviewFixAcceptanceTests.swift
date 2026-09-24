import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// Adversarial scenarios against the round-1 review fixes (brief A3): abandoned
/// deletion (W1), a failing profile and the shared intent ledger (W2), engine
/// start versus attempt end (W3), concurrent submits (W7), a hung create (W8),
/// and stray intents of tombstoned profiles (W9).
@Suite("Acceptance: round-1 fixes under attack", .timeLimit(.minutes(1)))
struct ReviewFixAcceptanceTests {
    private static let manifest = "cleanup-manifest.json"
    private static let catalog = "profiles.json"

    private static func ref(_ op: OperationID) -> OperationReference {
        OperationReference(rawValue: op.rawValue)!
    }

    private static func creates(_ calls: [Acceptance.Helper.Call]) -> [OperationID] {
        calls.compactMap { if case .create(_, let op) = $0 { return op } else { return nil } }
    }

    private static func recovers(_ calls: [Acceptance.Helper.Call]) -> [OperationID] {
        calls.compactMap { if case .recover(_, let op) = $0 { return op } else { return nil } }
    }

    // MARK: W1 abandoned deletion

    @Test("W1: a deletion that cannot record its entry leaves the profile connectable, and its leftover intent is recovered")
    func abandonedDeletionLeavesProfileConnectable() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        let op1 = try #require(world.helper.createdOperations.first)
        try world.blockWrites(to: Self.manifest)

        let deletion = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }

        #expect(deletion != .none)
        // The released lease's intent could not be cleared either (same file).
        #expect(try await world.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op1))])
        #expect(world.helper.liveLeases.isEmpty)
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))
        #expect(try await world.store.profile(id: Acceptance.idA) != nil)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(world.stored(Acceptance.idA) == Acceptance.savedA)

        try world.unblockWrites(to: Self.manifest)
        let (a2, _) = try await world.connectFully(Acceptance.idA)
        #expect(await world.state(Acceptance.idA) == .connected(a2))
        let calls = world.helper.calls
        let recoverOld = try #require(calls.firstIndex(of: .recover(Acceptance.idA, op1)))
        let op2 = try #require(Self.creates(calls).last)
        #expect(op2 != op1)
        #expect(recoverOld < calls.firstIndex(of: .create(Acceptance.idA, op2))!)
        #expect(try await world.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op2))])

        try await world.coordinator.deleteProfile(id: Acceptance.idA)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(world.backend.itemCount == 0)
    }

    @Test("W1: an abandoned deletion whose lease release was refused shows retryable cleanup, not a stuck teardown")
    func abandonedDeletionWithOwedReleaseShowsCleanupPending() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        _ = try await world.connectFully(Acceptance.idA)
        world.helper.scriptRemove(.fail(.protocolError(.quiescing)))
        try world.blockWrites(to: Self.manifest)

        _ = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }

        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .leaseRelease)
        #expect(summary.retryable)
        #expect(summary.failures == [.helper(.quiescing)])

        try world.unblockWrites(to: Self.manifest)
        try await world.coordinator.retryCleanup(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .disconnected })
        #expect(world.helper.liveLeases.isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
    }

    @Test("W1: an abandoned deletion of an idle profile lifts every gate")
    func abandonedDeletionOfIdleProfileLiftsGates() async throws {
        let world = try await Acceptance.World.make()
        try world.blockWrites(to: Self.manifest)
        _ = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }
        try world.unblockWrites(to: Self.manifest)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForAuthentication(a, .credentials([Acceptance.loginPassword])) })
        try await world.coordinator.submitCredential(
            profileID: Acceptance.idA, attemptID: a, slotID: Acceptance.loginPassword,
            secret: SecretBytes(copying: Acceptance.replacementA), remember: true
        )
        #expect(await world.startedSession(a) != nil)
    }

    @Test("W1: a catalog write that fails after the tombstone proceeds from the entry, owes a record, and retry finishes")
    func catalogWriteFailureAfterTombstone() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try world.blockWrites(to: Self.catalog)

        _ = await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) }

        #expect(try await world.store.cleanupEntries().map(\.profileID) == [Acceptance.idA])
        #expect(world.backend.itemCount == 0)
        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .profileDeletion)
        #expect(summary.failures.contains(.recordFailed))
        let reconnect = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(reconnect == .runtime(.profileNotFound) || reconnect == .runtime(.profileDeletionInProgress))

        try world.unblockWrites(to: Self.catalog)
        try await world.coordinator.retryCleanup(profileID: Acceptance.idA)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.diskStore().profiles().map(\.id) == [Acceptance.idB])
    }

    // MARK: W2 one failing profile and the shared ledger

    private func hammer(_ failure: HelperFailure) async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (b, _) = try await world.connectFully(Acceptance.idB)
        let opB = try #require(world.helper.createdOperations.first)
        world.helper.failCreates(for: Acceptance.idA, with: failure)
        world.helper.failRecovers(for: Acceptance.idA, with: failure)

        var peak = 0
        for _ in 0..<(ManifestContractBound.intents + 5) {
            _ = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) }
            let ownA = try await world.store.leaseIntents().filter { $0.profileID == Acceptance.idA }.count
            peak = max(peak, ownA)
        }
        #expect(peak <= 2, "profile A accumulated \(peak) intents")

        // The failing profile owes cleanup; it is not merely "failed".
        let summary = try #require(await world.state(Acceptance.idA).accCleanupSummary)
        #expect(summary.scope == .leaseRelease)
        #expect(summary.retryable == CleanupFailureCode(failure).isRetryable)

        // B is untouched and a fresh profile still gets an intent recorded.
        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(!world.helper.calls(for: Acceptance.idB).contains(.recover(Acceptance.idB, opB)))
        await world.coordinator.disconnect(profileID: Acceptance.idB)
        let (b2, _) = try await world.connectFully(Acceptance.idB)
        #expect(await world.state(Acceptance.idB) == .connected(b2))

        // Heal A: its leftover intent is recovered first, then it connects.
        world.helper.failCreates(for: Acceptance.idA, with: nil)
        world.helper.failRecovers(for: Acceptance.idA, with: nil)
        let (a, _) = try await world.connectFully(Acceptance.idA)
        #expect(await world.state(Acceptance.idA) == .connected(a))
        #expect(try await world.store.leaseIntents().filter { $0.profileID == Acceptance.idA }.count == 1)
    }

    private enum ManifestContractBound {
        static let intents = 128
    }

    @Test("W2: a profile whose creates are lost (unavailable) cannot exhaust the shared ledger")
    func lostRepliesDoNotExhaustLedger() async throws {
        try await hammer(.unavailable)
    }

    @Test("W2: a profile refused with quiescing cannot exhaust the shared ledger")
    func refusedCreatesDoNotExhaustLedger() async throws {
        try await hammer(.protocolError(.quiescing))
    }

    @Test("W2: recover-own-first never recovers another profile's or its own active intent")
    func recoverOwnFirstRespectsOwnership() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (b, _) = try await world.connectFully(Acceptance.idB)
        let (a, _) = try await world.connectFully(Acceptance.idA)
        let before = world.helper.calls.count

        try await world.coordinator.resumeCleanup()
        try await world.coordinator.retryCleanup(profileID: Acceptance.idA)
        try await world.coordinator.retryCleanup(profileID: Acceptance.idB)

        #expect(Self.recovers(Array(world.helper.calls.dropFirst(before))).isEmpty)
        #expect(await world.state(Acceptance.idA) == .connected(a))
        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(try await world.store.leaseIntents().count == 2)
        #expect(world.helper.liveLeases.count == 2)
    }

    // MARK: W3 engine start versus attempt end

    @Test("W3: cancelling while the engine is starting never pulls the credentials out from under it")
    func cancelDuringStartKeepsCredentialsReadable() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        world.engine.register(Acceptance.savedA, for: Acceptance.idA, slot: Acceptance.loginPassword)
        let starting = Acceptance.Latch()
        world.engine.parkStarts(on: starting)

        let connecting = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { starting.arrived == 1 })
        await world.coordinator.disconnect(profileID: Acceptance.idA)
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))

        starting.open()
        _ = try await connecting.value
        let session = try #require(world.engine.sessions(for: Acceptance.idA).first)
        #expect(await Acceptance.eventually { session.startCount == 1 })
        #expect(session.receivedSlots == [Acceptance.loginPassword: .init(matchesOwn: true, matchesForeign: false)])
        #expect(await Acceptance.holds { await world.state(Acceptance.idA) == .failed(.userCancelled) })
        #expect(world.helper.liveLeases.isEmpty)
        #expect(try await world.store.leaseIntents().isEmpty)
    }

    @Test("W3: deleting while the engine is starting still ends clean once start returns")
    func deleteDuringStartEndsClean() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let starting = Acceptance.Latch()
        world.engine.parkStarts(on: starting)

        let connecting = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { starting.arrived == 1 })
        try await world.coordinator.deleteProfile(id: Acceptance.idA)
        starting.open()
        _ = try? await connecting.value

        #expect(await Acceptance.holds { world.helper.liveLeases.isEmpty })
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(world.backend.itemCount == 0)
    }

    // MARK: W7 concurrent submits

    /// Whatever order two submits for one slot land in, a success must persist
    /// exactly the value the engine authenticated with (or nothing, if the
    /// winner was memory-only), never drop a remembered value silently.
    private func raceSubmits(firstRemember: Bool, secondRemember: Bool) async throws -> [String] {
        var violations: [String] = []
        for iteration in 0..<30 {
            let world = try await Acceptance.World.make()
            try await world.seed(Acceptance.savedA, Acceptance.idA)
            // "own" = the first value, "foreign" = the second (registered for B).
            world.engine.register(Acceptance.replacementA, for: Acceptance.idA, slot: Acceptance.loginPassword)
            world.engine.register(Acceptance.typedB, for: Acceptance.idB, slot: Acceptance.loginPassword)
            let a = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
            await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials }

            async let first = Acceptance.runtimeError {
                try await world.coordinator.submitCredential(
                    profileID: Acceptance.idA, attemptID: a, slotID: Acceptance.loginPassword,
                    secret: SecretBytes(copying: Acceptance.replacementA), remember: firstRemember
                )
            }
            async let second = Acceptance.runtimeError {
                try await world.coordinator.submitCredential(
                    profileID: Acceptance.idA, attemptID: a, slotID: Acceptance.loginPassword,
                    secret: SecretBytes(copying: Acceptance.typedB), remember: secondRemember
                )
            }
            let results = await [first, second]
            guard let session = await world.startedSession(a) else {
                violations.append("#\(iteration) no engine start; results=\(results)")
                continue
            }
            session.emit(.authenticated)
            session.emit(.connected)
            await world.reach(Acceptance.idA) { $0 == .connected(a) }

            let received = session.receivedSlots[Acceptance.loginPassword]
            let usedFirst = received?.matchesOwn == true
            let usedSecond = received?.matchesForeign == true
            let rememberedWinner = usedFirst ? firstRemember : (usedSecond ? secondRemember : false)
            let expectedStored = !rememberedWinner ? Acceptance.savedA
                : (usedFirst ? Acceptance.replacementA : Acceptance.typedB)
            let accepted = results.filter { $0 == .none }.count
            if accepted != 1 || !(usedFirst || usedSecond) || world.stored(Acceptance.idA) != expectedStored {
                violations.append("#\(iteration) results=\(results) first=\(usedFirst) second=\(usedSecond) stored-matches=\(world.stored(Acceptance.idA) == expectedStored)")
            }
            if world.writes().contains(where: { if case .delete = $0 { return true } else { return false } }) {
                violations.append("#\(iteration) a submit race deleted the saved item")
            }
        }
        return violations
    }

    @Test("W7: two remembered submits for one slot: exactly one wins and its value is the one saved")
    func doubleRememberedSubmit() async throws {
        let violations = try await raceSubmits(firstRemember: true, secondRemember: true)
        #expect(violations.isEmpty, "\(violations)")
    }

    @Test("W7: a remembered and a memory-only submit racing: the saved value always matches what authenticated")
    func rememberedVersusMemoryOnlySubmit() async throws {
        let violations = try await raceSubmits(firstRemember: true, secondRemember: false)
        #expect(violations.isEmpty, "\(violations)")
    }

    // MARK: W8 hung create

    @Test("W8: a hung create's operation is recoverable once its attempt ends, and a late reply is compensated")
    func hungCreateIsRecoverableAfterEnd() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let hung = Acceptance.Latch()
        world.helper.scriptCreate(.parked(hung))

        let connecting = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { hung.arrived == 1 })
        let op1 = try #require(world.helper.createdOperations.first)
        await world.coordinator.disconnect(profileID: Acceptance.idA)
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))

        try await world.coordinator.retryCleanup(profileID: Acceptance.idA)
        #expect(Self.recovers(world.helper.calls) == [op1])
        #expect(try await world.store.leaseIntents().isEmpty)

        hung.open()
        _ = try? await connecting.value
        #expect(await Acceptance.eventually { world.helper.liveLeases.isEmpty })
        #expect(try await world.store.leaseIntents().isEmpty)
        #expect(await world.state(Acceptance.idA) == .failed(.userCancelled))
    }

    @Test("W8: reconnecting while an old create hangs; the old late reply never disturbs the new attempt")
    func lateReplyDoesNotDisturbNextAttempt() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let hung = Acceptance.Latch()
        world.helper.scriptCreate(.parked(hung))

        let first = Task { try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { hung.arrived == 1 })
        let op1 = try #require(world.helper.createdOperations.first)
        await world.coordinator.disconnect(profileID: Acceptance.idA)

        let (a2, _) = try await world.connectFully(Acceptance.idA)
        let op2 = try #require(world.helper.createdOperations.last)
        #expect(op2 != op1)
        #expect(Self.recovers(world.helper.calls).contains(op1))

        hung.open()
        _ = try? await first.value
        #expect(await Acceptance.eventually { world.helper.liveLeases.keys.map { $0 } == [op2] })
        #expect(await Acceptance.holds { await world.state(Acceptance.idA) == .connected(a2) })
        #expect(try await world.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op2))])
    }

    // MARK: W9 stray intents of tombstoned profiles

    /// The entry must survive resume (a non-retryable step) so the profile is
    /// still tombstoned when stray intents are considered; an entry that
    /// finishes first makes the profile look live and hides the gap.
    @Test("W9: restart recovers a still-tombstoned profile's intent that its entry does not list")
    func strayTombstonedIntentIsRecovered() async throws {
        let world = try await Acceptance.World.make()
        let stray = OperationID()
        let listed = OperationID()
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(stray))
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(listed))
        let steps: [CleanupStep] = [
            .credentialSweep(slot: nil, status: .pending),
            .helperLeaseRecover(
                operation: Self.ref(listed),
                status: .failed(retryable: false, code: CleanupFailureCode.conflict.rawValue)
            ),
        ]
        try await world.store.deleteProfile(id: Acceptance.idA, cleanupSteps: steps)

        let next = try await world.restarted()
        _ = await Acceptance.runtimeError { try await next.coordinator.resumeCleanup() }

        #expect(next.helper.calls == [.recover(Acceptance.idA, stray)])
        #expect(try await next.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(listed))])
        #expect(try await next.store.cleanupEntries().map(\.profileID) == [Acceptance.idA])
    }

    @Test("W9: a listed intent is recovered once, by its step, not a second time as a stray")
    func listedIntentIsRecoveredOnce() async throws {
        let world = try await Acceptance.World.make()
        let op = OperationID()
        try await world.store.recordLeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))
        try await world.store.deleteProfile(id: Acceptance.idA, cleanupSteps: [
            .helperLeaseRecover(operation: Self.ref(op), status: .pending),
        ])
        let next = try await world.restarted()
        next.helper.scriptRecover(.fail(.protocolError(.conflict)))

        _ = await Acceptance.runtimeError { try await next.coordinator.resumeCleanup() }

        #expect(next.helper.calls.filter { $0 == .recover(Acceptance.idA, op) }.count == 1)
        #expect(try await next.store.leaseIntents() == [LeaseIntent(profileID: Acceptance.idA, operation: Self.ref(op))])
    }
}
