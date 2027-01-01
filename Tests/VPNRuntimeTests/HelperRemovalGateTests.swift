import Testing
import VPNCore
@testable import VPNRuntime

/// Brief amendment A8-1: while the helper is being removed, no profile gains
/// an attempt, and the profiles that already have one are reported.
@Suite("Helper removal gate", .timeLimit(.minutes(1)))
struct HelperRemovalGateTests {
    @Test("begin reports the profiles with an attempt and refuses new connects until end")
    func gateRefusesAndReports() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
        let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
        _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)

        let removal = try #require(await h.coordinator.beginHelperRemoval())
        #expect(removal.active == [a.id])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: b.id, slot: login)
        await #expect(throws: RuntimeError.helperRemovalInProgress) {
            try await h.coordinator.connect(profileID: b.id)
        }
        #expect(await h.coordinator.state(of: b.id) == .disconnected)
        #expect(!h.helper.calls.contains { if case .create(b.id, _) = $0 { return true } else { return false } })

        await h.coordinator.endHelperRemoval(removal.token)
        _ = try await h.coordinator.connect(profileID: b.id)
        #expect(await h.coordinator.state(of: b.id).attemptID != nil)
    }

    @Test("with no attempt anywhere, begin reports none")
    func idle() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
        let removal = try #require(await h.coordinator.beginHelperRemoval())
        #expect(removal.active.isEmpty)
        await h.coordinator.endHelperRemoval(removal.token)
    }

    @Test("a connect already past the coordinator's check is refused at the runtime's guard")
    func runtimeGuard() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
        // Drive the runtime directly, as a connect suspended between the
        // coordinator's check and the runtime would reach it.
        let gate = HelperRemovalGate()
        let runtime = ProfileRuntime(
            profileID: a.id,
            dependencies: RuntimeDependencies(
                profileStore: h.profileStore,
                credentialStore: h.credentialStore,
                helper: h.helper,
                clock: ContinuousClock(),
                timeouts: .default,
                observer: nil,
                removalGate: gate
            )
        )
        _ = gate.close()
        await #expect(throws: RuntimeError.helperRemovalInProgress) {
            try await runtime.connect(profile: a, adapter: h.adapter, signIn: h.adapter.plainSignIn(a), promptingFor: [])
        }
        #expect(!(await runtime.hasAttempt))
        #expect(h.helper.calls.isEmpty)
    }

    @Test("many connects racing begin: every attempt that exists afterwards was reported", arguments: 0..<10)
    func manyProfilesRace(iteration: Int) async throws {
        let ids = (0..<24).map { _ in ProfileID() }
        let profiles = try ids.enumerated().map { index, id in
            try RuntimeFixtures.profile(id, name: "Profile \(index)")
        }
        let h = try await RuntimeHarness.make(profiles: profiles, slots: [login])
        for id in ids {
            try await h.saveCredential(RuntimeFixtures.secretA, profileID: id, slot: login)
        }
        let connects = ids.map { id in Task { try? await h.coordinator.connect(profileID: id) } }
        for _ in 0..<(iteration % 4) { await Task.yield() }
        let removal = try #require(await h.coordinator.beginHelperRemoval())
        let reported = Set(removal.active)
        for connect in connects { _ = await connect.value }
        var withAttempt: Set<ProfileID> = []
        for id in ids where await h.coordinator.state(of: id).attemptID != nil {
            withAttempt.insert(id)
        }
        #expect(withAttempt == reported)
        await h.coordinator.endHelperRemoval(removal.token)
    }

    @Test("connects racing begin either land in its report or are refused", arguments: 0..<20)
    func race(iteration: Int) async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
        let connect = Task { try await h.coordinator.connect(profileID: a.id) }
        for _ in 0..<(iteration % 5) { await Task.yield() }
        let removal = try #require(await h.coordinator.beginHelperRemoval())
        let reported = removal.active
        let result = await connect.result
        let hasAttempt = await h.coordinator.state(of: a.id).attemptID != nil
        switch result {
        case .success:
            // The attempt exists; begin must have named it unless it started
            // after begin, which the gate refuses.
            #expect(reported == [a.id])
        case .failure(let error):
            #expect(error as? RuntimeError == .helperRemovalInProgress)
            #expect(reported.isEmpty)
        }
        #expect(hasAttempt == (reported == [a.id]))
        await h.coordinator.endHelperRemoval(removal.token)
    }

    @Test("a nested begin is refused and leaves the outer removal's gate closed")
    func nestedBeginRefused() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
        let outer = try #require(await h.coordinator.beginHelperRemoval())
        #expect(await h.coordinator.beginHelperRemoval() == nil)
        await #expect(throws: RuntimeError.helperRemovalInProgress) {
            try await h.coordinator.connect(profileID: a.id)
        }
        await h.coordinator.endHelperRemoval(outer.token)
        _ = try await h.coordinator.connect(profileID: a.id)
    }

    @Test("an ended removal's token cannot reopen the gate a later removal closed")
    func staleTokenKeepsTheGateClosed() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
        let first = try #require(await h.coordinator.beginHelperRemoval())
        await h.coordinator.endHelperRemoval(first.token)
        let second = try #require(await h.coordinator.beginHelperRemoval())
        await h.coordinator.endHelperRemoval(first.token)
        await #expect(throws: RuntimeError.helperRemovalInProgress) {
            try await h.coordinator.connect(profileID: a.id)
        }
        await h.coordinator.endHelperRemoval(second.token)
        _ = try await h.coordinator.connect(profileID: a.id)
    }

    @Test("the gate is closed before the scan: a connect issued while the scan is parked is refused")
    func closedBeforeScan() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let b = try RuntimeFixtures.profile(RuntimeFixtures.idB, name: RuntimeFixtures.nameB)
        let h = try await RuntimeHarness.make(profiles: [a, b], slots: [login])
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: b.id, slot: login)
        let parked = AsyncGate()
        let coordinator = RuntimeCoordinator(
            dependencies: RuntimeDependencies(
                profileStore: h.profileStore,
                credentialStore: h.credentialStore,
                helper: h.helper,
                clock: ContinuousClock(),
                timeouts: .default,
                observer: nil,
                beforeRemovalScanQuery: { _ in await parked.wait() }
            ),
            adapters: EngineAdapterRegistry(adapters: [h.adapter])
        )
        // Give profile A a runtime, so the scan has one to query and park on.
        try await h.saveCredential(RuntimeFixtures.secretA, profileID: a.id, slot: login)
        _ = try await coordinator.connect(profileID: a.id)
        await coordinator.disconnect(profileID: a.id)

        let scan = Task { await coordinator.beginHelperRemoval() }
        #expect(await eventually { parked.arrivedCount > 0 })
        await #expect(throws: RuntimeError.helperRemovalInProgress) {
            try await coordinator.connect(profileID: b.id)
        }
        parked.open()
        let removal = try #require(await scan.value)
        #expect(removal.active.isEmpty)
        #expect(await coordinator.state(of: b.id).attemptID == nil)
        await coordinator.endHelperRemoval(removal.token)
    }

    @Test("a disconnect parked in lease release still counts as an attempt")
    func parkedDisconnectIsReported() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login])
        _ = try await h.connectToConnected(a.id, saved: RuntimeFixtures.secretA)
        let release = AsyncGate()
        h.helper.scriptRemove(.gated(release, then: .removed))
        let disconnect = Task { await h.coordinator.disconnect(profileID: a.id) }
        #expect(await eventually { release.arrivedCount > 0 })

        let removal = try #require(await h.coordinator.beginHelperRemoval())
        #expect(removal.active == [a.id])
        await h.coordinator.endHelperRemoval(removal.token)
        release.open()
        await disconnect.value
        #expect(await h.coordinator.state(of: a.id) == .disconnected)
    }
}
