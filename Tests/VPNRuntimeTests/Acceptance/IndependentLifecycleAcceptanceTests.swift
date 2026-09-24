import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// PRD journey "Run independent profile lifecycles" and PRD "Runtime
/// coordination": stopping, deleting, renaming, or failing one profile cannot
/// change another's state or lease.
@Suite("Acceptance: independent profile lifecycles", .timeLimit(.minutes(1)))
struct IndependentLifecycleAcceptanceTests {
    private static let allSlots = [
        Acceptance.loginPassword, Acceptance.certificatePassphrase, Acceptance.privateKeyPassphrase,
    ]

    private static func value(_ profile: String, _ slot: CredentialSlotID) -> [UInt8] {
        Array("acc-\(profile)-\(slot.rawValue)-sentinel".utf8)
    }

    private static func intent(_ id: ProfileID, _ op: OperationID) -> LeaseIntent {
        LeaseIntent(profileID: id, operation: OperationReference(rawValue: op.rawValue)!)
    }

    @Test("two profiles connect concurrently and each engine session receives only its own credentials")
    func twoProfilesReceiveOnlyTheirOwnCredentials() async throws {
        let engine = Acceptance.Engine(descriptors: Self.allSlots.map { Acceptance.descriptor($0) })
        let world = try await Acceptance.World.make(engine: engine)
        for slot in Self.allSlots {
            try await world.seed(Self.value("a", slot), Acceptance.idA, slot)
            try await world.seed(Self.value("b", slot), Acceptance.idB, slot)
            engine.register(Self.value("a", slot), for: Acceptance.idA, slot: slot)
            engine.register(Self.value("b", slot), for: Acceptance.idB, slot: slot)
        }

        async let attemptA = world.coordinator.connect(profileID: Acceptance.idA)
        async let attemptB = world.coordinator.connect(profileID: Acceptance.idB)
        let (a, b) = try await (attemptA, attemptB)
        #expect(a != b)

        let sessionA = try #require(await world.startedSession(a))
        let sessionB = try #require(await world.startedSession(b))
        #expect(sessionA.profileID == Acceptance.idA)
        #expect(sessionB.profileID == Acceptance.idB)

        let expected = Acceptance.Session.Received(matchesOwn: true, matchesForeign: false)
        #expect(sessionA.receivedSlots == Dictionary(uniqueKeysWithValues: Self.allSlots.map { ($0, expected) }))
        #expect(sessionB.receivedSlots == Dictionary(uniqueKeysWithValues: Self.allSlots.map { ($0, expected) }))

        // Interleave the two engines' events.
        sessionB.emit(.authenticated)
        sessionA.emit(.authenticated)
        sessionA.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
        #expect(await world.state(Acceptance.idB) != .connected(b))
        sessionB.emit(.connected)
        #expect(await world.reach(Acceptance.idB) { $0 == .connected(b) })
        #expect(await world.state(Acceptance.idA) == .connected(a))

        // One lease per profile, each created under its own profile ID.
        let creates = world.helper.calls.filter { if case .create = $0 { return true } else { return false } }
        #expect(Set(creates.map(\.profileID)) == [Acceptance.idA, Acceptance.idB])
        #expect(creates.count == 2)
        // No state ever carried the other profile's attempt.
        #expect(world.log.states(Acceptance.idA).allSatisfy { $0.attemptID == nil || $0.attemptID == a })
        #expect(world.log.states(Acceptance.idB).allSatisfy { $0.attemptID == nil || $0.attemptID == b })
    }

    @Test("a second connect on a busy profile is refused without touching the running attempt")
    func secondConnectOnBusyProfileIsRefused() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let (a, _) = try await world.connectFully(Acceptance.idA)
        let callsBefore = world.helper.calls.count

        let second = await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) }
        #expect(second == .runtime(.attemptInProgress))
        #expect(await world.state(Acceptance.idA) == .connected(a))
        #expect(world.helper.calls.count == callsBefore)
    }

    @Test("disconnecting A leaves B connected with its lease")
    func stoppingOneLeavesTheOther() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (_, _) = try await world.connectFully(Acceptance.idA)
        let (b, _) = try await world.connectFully(Acceptance.idB)
        let opB = try #require(world.helper.calls(for: Acceptance.idB).compactMap {
            if case .create(_, let op) = $0 { return op } else { return nil }
        }.last)
        let mark = world.log.count
        let callsBefore = world.helper.calls(for: Acceptance.idB).count

        await world.coordinator.disconnect(profileID: Acceptance.idA)

        #expect(await world.state(Acceptance.idA) == .disconnected)
        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(world.log.states(Acceptance.idB, after: mark).isEmpty)
        #expect(world.helper.calls(for: Acceptance.idB).count == callsBefore)
        #expect(try await world.store.leaseIntents().contains(Self.intent(Acceptance.idB, opB)))
        #expect(!(try await world.store.leaseIntents().contains { $0.profileID == Acceptance.idA }))
    }

    @Test("A's engine exiting fails only A, with the exit status, and releases only A's lease")
    func processExitIsIndependent() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (_, sessionA) = try await world.connectFully(Acceptance.idA)
        let (b, _) = try await world.connectFully(Acceptance.idB)
        let mark = world.log.count
        let callsB = world.helper.calls(for: Acceptance.idB).count

        sessionA?.emit(.exited(status: 3))

        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.processExited(status: 3)) })
        #expect(await Acceptance.eventually {
            world.helper.calls(for: Acceptance.idA).contains { if case .remove = $0 { return true } else { return false } }
        })
        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(world.log.states(Acceptance.idB, after: mark).isEmpty)
        #expect(world.helper.calls(for: Acceptance.idB).count == callsB)
        // No automatic reconnect after a failure.
        #expect(await Acceptance.holds { await world.state(Acceptance.idA) == .failed(.processExited(status: 3)) })
        #expect(world.engine.sessions(for: Acceptance.idA).count == 1)
    }

    @Test("a zero connect timeout still fires (clamped, never 'no timeout') and fails only that profile")
    func connectTimeoutIsIndependentAndFailsClosed() async throws {
        let timeouts = RuntimeTimeouts(connect: .zero, disconnect: .zero)
        #expect(timeouts.connect == RuntimeTimeouts.minimum)
        #expect(RuntimeTimeouts(connect: .seconds(-5), disconnect: .seconds(-1)).disconnect == RuntimeTimeouts.minimum)

        let world = try await Acceptance.World.make(timeouts: timeouts)
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (b, _) = try await world.connectFully(Acceptance.idB)

        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        _ = try #require(await world.startedSession(a))
        #expect(await Acceptance.eventually { world.clock.sleeperCount >= 1 })
        let mark = world.log.count

        world.clock.advance(by: .seconds(1))

        #expect(await world.reach(Acceptance.idA) { $0 == .failed(.timedOut(.connecting)) })
        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(world.log.states(Acceptance.idB, after: mark).isEmpty)
    }

    @Test("waiting for the user is never bounded by the connect timeout")
    func waitingForAuthenticationHasNoDeadline() async throws {
        let world = try await Acceptance.World.make(timeouts: RuntimeTimeouts(connect: .seconds(1), disconnect: .seconds(1)))
        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0 == .waitingForAuthentication(a, .credentials([Acceptance.loginPassword])) })

        world.clock.advance(by: .seconds(3600))

        #expect(await Acceptance.holds {
            await world.state(Acceptance.idA) == .waitingForAuthentication(a, .credentials([Acceptance.loginPassword]))
        })
        // No helper state while paused on the user.
        #expect(world.helper.calls.isEmpty)
    }

    @Test("a stop that hangs is bounded by the disconnect timeout")
    func disconnectTimeoutBoundsAHungStop() async throws {
        let world = try await Acceptance.World.make(timeouts: RuntimeTimeouts(connect: .seconds(60), disconnect: .seconds(2)))
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        let hung = Acceptance.Latch()
        world.engine.parkStops(on: hung)
        let (a, _) = try await world.connectFully(Acceptance.idA)

        let stopping = Task { await world.coordinator.disconnect(profileID: Acceptance.idA) }
        #expect(await Acceptance.eventually { hung.arrived == 1 })
        #expect(await Acceptance.eventually { world.clock.sleeperCount >= 1 })
        world.clock.advance(by: .seconds(2))

        let returned = await Acceptance.eventually { await world.state(Acceptance.idA) != .disconnecting(a) }
        #expect(returned)
        #expect(await world.state(Acceptance.idA) != .connected(a))
        hung.open()
        await stopping.value
    }

    @Test("renaming A mid-attempt changes nothing for A's attempt or for B")
    func renameMidAttemptHasNoEffect() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        let (b, _) = try await world.connectFully(Acceptance.idB)
        let a = try await world.coordinator.connect(profileID: Acceptance.idA)
        #expect(await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials })
        let mark = world.log.count

        try await world.store.upsert(Acceptance.profileA.renamed(to: "Profile A Renamed"))

        #expect(await world.state(Acceptance.idA) == .waitingForAuthentication(a, .credentials([Acceptance.loginPassword])))
        try await world.coordinator.submitCredential(
            profileID: Acceptance.idA,
            attemptID: a,
            slotID: Acceptance.loginPassword,
            secret: SecretBytes(copying: Acceptance.replacementA),
            remember: false
        )
        let session = try #require(await world.startedSession(a))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await world.reach(Acceptance.idA) { $0 == .connected(a) })
        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(world.log.states(Acceptance.idB, after: mark).isEmpty)
    }

    @Test("deleting A while B is connected leaves B's state, credential, and lease intact")
    func deletingOneLeavesTheOther() async throws {
        let world = try await Acceptance.World.make()
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedB, Acceptance.idB)
        _ = try await world.connectFully(Acceptance.idA)
        let (b, _) = try await world.connectFully(Acceptance.idB)
        let opB = try #require(world.helper.calls(for: Acceptance.idB).compactMap {
            if case .create(_, let op) = $0 { return op } else { return nil }
        }.last)
        let mark = world.log.count
        let callsB = world.helper.calls(for: Acceptance.idB).count

        try await world.coordinator.deleteProfile(id: Acceptance.idA)

        #expect(await world.state(Acceptance.idB) == .connected(b))
        #expect(world.log.states(Acceptance.idB, after: mark).isEmpty)
        #expect(world.helper.calls(for: Acceptance.idB).count == callsB)
        #expect(world.stored(Acceptance.idB) == Acceptance.savedB)
        #expect(world.stored(Acceptance.idA) == nil)
        #expect(try await world.store.leaseIntents() == [Self.intent(Acceptance.idB, opB)])
        #expect(try await world.store.cleanupEntries().isEmpty)
        #expect(try await world.store.profiles().map(\.id) == [Acceptance.idB])
    }
}
