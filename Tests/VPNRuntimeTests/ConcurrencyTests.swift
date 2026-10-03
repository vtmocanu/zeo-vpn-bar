import Foundation
import Testing
import VPNCore
import VPNRuntime

@Test(.timeLimit(.minutes(1)))
func twoProfilesConnectConcurrentlyWithOnlyTheirOwnCredentials() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    try await h.saveCredential(RuntimeFixtures.secretB, profileID: b.id, slot: login)
    h.adapter.expect(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.adapter.expect(RuntimeFixtures.secretB, profileID: b.id, slot: login)

    async let startA = h.coordinator.connect(profileID: a.id)
    async let startB = h.coordinator.connect(profileID: b.id)
    let (attemptA, attemptB) = try await (startA, startB)
    #expect(attemptA != attemptB)

    let sessionA = try #require(h.adapter.session(for: attemptA))
    let sessionB = try #require(h.adapter.session(for: attemptB))
    // Interleaved events.
    sessionA.emit(.authenticated)
    sessionB.emit(.authenticated)
    sessionB.emit(.connected)
    sessionA.emit(.connected)

    #expect(await h.awaitState(a.id) { $0 == .connected(attemptA) })
    #expect(await h.awaitState(b.id) { $0 == .connected(attemptB) })
    // Each session saw exactly its own profile's secret.
    #expect(sessionA.receivedMatches == [login: true])
    #expect(sessionB.receivedMatches == [login: true])

    let creates = h.helper.calls.compactMap { call -> ProfileID? in
        if case .create(let id, _) = call { return id }
        return nil
    }
    #expect(Set(creates) == [a.id, b.id])
    #expect(try await h.profileStore.leaseIntents().count == 2)
}

@Test(.timeLimit(.minutes(1)))
func anEventPushedThroughAnotherProfilesSessionChangesNothing() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    let (attemptA, _) = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    let (attemptB, sessionB) = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)

    // A-tagged events delivered through B's session.
    sessionB.emitRaw(EngineEvent(attemptID: attemptA, kind: .exited(status: 1)))
    sessionB.emitRaw(EngineEvent(attemptID: attemptA, kind: .authenticationRejected))
    await settle()

    #expect(await h.coordinator.state(of: a.id) == .connected(attemptA))
    #expect(await h.coordinator.state(of: b.id) == .connected(attemptB))
    #expect(!h.helper.calls.contains { if case .remove = $0 { return true } else { return false } })
}

@Test(.timeLimit(.minutes(1)))
func oneProfileExitingLeavesTheOtherConnectedWithItsLease() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    let (_, sessionA) = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
    let (attemptB, _) = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)

    sessionA.emit(.exited(status: 3))
    #expect(await h.awaitState(a.id) { $0 == .failed(.processExited(status: 3)) })
    #expect(await h.coordinator.state(of: b.id) == .connected(attemptB))

    let removedProfiles = h.helper.calls.compactMap { call -> ProfileID? in
        if case .remove(let id, _) = call { return id }
        return nil
    }
    #expect(removedProfiles == [a.id])
    let remaining = try await h.profileStore.leaseIntents()
    #expect(remaining.map(\.profileID) == [b.id])
}

@Test(.timeLimit(.minutes(1)))
func oneProfileTimingOutLeavesTheOtherConnected() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    let (attemptB, _) = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)

    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let attemptA = try await h.coordinator.connect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .connecting(attemptA))
    #expect(await eventually { h.clock.pendingSleepers == 1 })

    h.clock.advance(by: .seconds(59))
    await settle()
    #expect(await h.coordinator.state(of: a.id) == .connecting(attemptA))

    h.clock.advance(by: .seconds(1))
    #expect(await h.awaitState(a.id) { $0 == .failed(.timedOut(.connecting)) })
    #expect(await h.coordinator.state(of: b.id) == .connected(attemptB))
}

@Test(.timeLimit(.minutes(1)))
func aZeroTimeoutStillFailsAndNeverHangs() async throws {
    #expect(RuntimeTimeouts(connect: .zero, disconnect: .seconds(-5)).connect == RuntimeTimeouts.minimum)
    #expect(RuntimeTimeouts(connect: .zero, disconnect: .seconds(-5)).disconnect == RuntimeTimeouts.minimum)

    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(
        profiles: [a],
        slots: [login],
        timeouts: RuntimeTimeouts(connect: .zero, disconnect: .zero)
    )
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    try await h.coordinator.connect(profileID: a.id)
    #expect(await eventually { h.clock.pendingSleepers == 1 })
    h.clock.advance(by: RuntimeTimeouts.minimum)
    #expect(await h.awaitState(a.id) { $0 == .failed(.timedOut(.connecting)) })
}

@Test(.timeLimit(.minutes(1)))
func aStopThatNeverReturnsIsBoundedByTheDisconnectTimeout() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    let gate = AsyncGate()
    h.adapter.gateStops(gate)
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)

    let disconnecting = Task { await h.coordinator.disconnect(profileID: a.id) }
    #expect(await eventually { gate.arrivedCount == 1 && h.clock.pendingSleepers == 1 })
    h.clock.advance(by: .seconds(15))
    await disconnecting.value
    #expect(await h.coordinator.state(of: a.id) == .failed(.timedOut(.disconnecting)))
    #expect(try await h.profileStore.leaseIntents().isEmpty)
    gate.open()
}

@Test(.timeLimit(.minutes(1)))
func renamingAProfileMidAttemptAffectsNeitherProfile() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
    let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
    let (attemptB, _) = try await h.connectToConnected(b.id, saved: RuntimeFixtures.secretB)

    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let attemptA = try await h.coordinator.connect(profileID: a.id)
    try await h.profileStore.upsert(RuntimeFixtures.profile(a.id, name: "Profile A Renamed"))

    let sessionA = try #require(h.adapter.session(for: attemptA))
    sessionA.emit(.authenticated)
    sessionA.emit(.connected)
    #expect(await h.awaitState(a.id) { $0 == .connected(attemptA) })
    #expect(await h.coordinator.state(of: b.id) == .connected(attemptB))
    #expect(try await h.profileStore.leaseIntents().count == 2)
}

/// W3 (auditor, TSan): an attempt ended while the engine is still starting must
/// not wipe the credentials underneath it; the post-start wipe does it.
@Test(.timeLimit(.minutes(1)))
func cancellingDuringEngineStartDoesNotWipeTheCredentialsUnderneathIt() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    h.adapter.expect(RuntimeFixtures.secretA, profileID: a.id, slot: login)
    let gate = AsyncGate()
    h.adapter.gateStarts(gate)

    let connecting = Task { try await h.coordinator.connect(profileID: a.id) }
    #expect(await eventually { gate.arrivedCount == 1 })
    await h.coordinator.disconnect(profileID: a.id)
    #expect(await h.coordinator.state(of: a.id) == .failed(.userCancelled))

    gate.open()
    let attempt = try await connecting.value
    let session = try #require(h.adapter.session(for: attempt))
    #expect(session.receivedMatches == [login: true])
}

/// X2: the real stall shape (a stop-gated fake parked in a runtime-spawned
/// task, the test awaiting a Task that never finishes) must END with a
/// recorded failure once the gate's bound passes, not stall the run.
@Test(.timeLimit(.minutes(1)))
func aNeverOpenedGateEndsTheTestWithARecordedFailure() async throws {
    let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
    let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
    _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)

    let clock = ContinuousClock()
    let started = clock.now
    try await withKnownIssue("the gate is deliberately never opened") {
        let gate = AsyncGate(bound: .seconds(1))
        h.adapter.gateStops(gate)
        // Stop is gated only for sessions made from now on, so reconnect.
        await h.coordinator.disconnect(profileID: a.id)
        let attempt = try await h.coordinator.connect(profileID: a.id)
        let session = try #require(h.adapter.session(for: attempt))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await h.awaitState(a.id) { $0 == .connected(attempt) })

        let stalled = Task { await h.coordinator.disconnect(profileID: a.id) }
        #expect(await eventually { gate.arrivedCount == 1 })
        await stalled.value
        // The stop reached this gate (a failure here is not matched
        // as the known issue below, so it fails the test).
        #expect(gate.arrivedCount == 1)
    } matching: { issue in
        issue.comments.contains { $0.rawValue.contains("AsyncGate was still closed") }
    }
    // This interval also includes disconnect/reconnect and manifest I/O.
    // The known-issue match above proves the one-second watchdog fired; the
    // finite wall bound accommodates full-suite sanitizer scheduling load.
    #expect(clock.now - started < .seconds(30))
    #expect(await h.coordinator.state(of: a.id) == .disconnected)
}
