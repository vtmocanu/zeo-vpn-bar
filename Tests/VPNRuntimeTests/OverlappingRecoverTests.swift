import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// While one Retry Cleanup waits for the helper, a second one or a Connect can
/// ask for the same lease. The app itself does so at login, and stops when a
/// deletion begins.
@Suite("Overlapping lease recovers", .timeLimit(.minutes(1)))
struct OverlappingRecoverTests {
    private static let login = CredentialSlotID(rawValue: "login-password")!

    /// A profile that still owes the lease of a connection that ended.
    private static func owing() async throws -> (h: RuntimeHarness, id: ProfileID, operation: OperationID) {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [profile], slots: [login])
        _ = try await h.connectToConnected(profile.id, saved: RuntimeFixtures.secretA)
        h.helper.scriptRemove(.failed(.protocolError(.quiescing)))
        await h.coordinator.disconnect(profileID: profile.id)
        let recorded = try #require(try await h.intents().first)
        let operation = try #require(OperationID(rawValue: recorded))
        return (h, profile.id, operation)
    }

    private static func recovers(_ h: RuntimeHarness, _ id: ProfileID, _ operation: OperationID) -> Int {
        h.helper.calls.filter { $0 == .recover(id, operation) }.count
    }

    private static func pending(_ code: CleanupFailureCode) -> ProfileRuntimeState {
        .cleanupPending(CleanupSummary(scope: .leaseRelease, retryable: code.isRetryable, failures: [.helper(code)]))
    }

    @Test("a failure that arrives after another recover released the lease owes nothing")
    func lateFailure() async throws {
        let (h, id, operation) = try await Self.owing()
        let gate = AsyncGate()
        h.helper.scriptRecover(.gated(gate, then: .failed(.protocolError(.conflict))), .removed)
        let first = Task { try await h.coordinator.retryCleanup(profileID: id) }
        #expect(await eventually { gate.arrivedCount == 1 })
        try await h.coordinator.retryCleanup(profileID: id)
        #expect(await h.coordinator.state(of: id) == .disconnected)
        gate.open()
        try await first.value
        #expect(Self.recovers(h, id, operation) == 2)
        // What the app shows. The coordinator has let go of the runtime by now
        // and would answer "disconnected" in any case.
        #expect(h.recorder.states(for: id).last == .disconnected)
    }

    @Test("a failure of a lease that nobody released stays owed")
    func stillOwed() async throws {
        let (h, id, _) = try await Self.owing()
        h.helper.scriptRecover(.failed(.protocolError(.internalFailure)))
        try await h.coordinator.retryCleanup(profileID: id)
        #expect(await h.coordinator.state(of: id) == Self.pending(.internalFailure))
    }

    @Test("a failure that arrives after a Connect released the lease and has ended again owes nothing")
    func lateFailureAfterConnect() async throws {
        let (h, id, operation) = try await Self.owing()
        let gate = AsyncGate()
        h.helper.scriptRecover(.gated(gate, then: .failed(.protocolError(.conflict))), .removed)
        let first = Task { try await h.coordinator.retryCleanup(profileID: id) }
        #expect(await eventually { gate.arrivedCount == 1 })
        try await h.coordinator.connect(profileID: id)
        #expect(Self.recovers(h, id, operation) == 2)
        await h.coordinator.disconnect(profileID: id)
        #expect(await h.coordinator.state(of: id) == .failed(.userCancelled))
        gate.open()
        try await first.value
        #expect(await h.coordinator.state(of: id) == .failed(.userCancelled))
    }

    @Test("a Connect goes on when its own recover fails after another one released the lease")
    func lateFailureOfConnect() async throws {
        let (h, id, operation) = try await Self.owing()
        let retry = AsyncGate(), connect = AsyncGate()
        h.helper.scriptRecover(
            .gated(retry, then: .removed), .gated(connect, then: .failed(.protocolError(.conflict)))
        )
        // The retry is first: Connect claims the operation, which would keep a
        // later retry from asking.
        let retrying = Task { try await h.coordinator.retryCleanup(profileID: id) }
        #expect(await eventually { retry.arrivedCount == 1 })
        let connecting = Task { try await h.coordinator.connect(profileID: id) }
        #expect(await eventually { connect.arrivedCount == 1 })
        retry.open()
        try await retrying.value
        connect.open()
        let attempt = try await connecting.value
        #expect(Self.recovers(h, id, operation) == 2)
        #expect(await h.coordinator.state(of: id) == .connecting(attempt))
    }

    @Test("once a deletion began, only the deletion asks for the leases that are left")
    func deletionMeanwhile() async throws {
        let (h, id, first) = try await Self.owing()
        let second = OperationID()
        try await h.profileStore.recordLeaseIntent(
            profileID: id, operation: try #require(OperationReference(rawValue: second.rawValue))
        )
        let gate = AsyncGate()
        h.helper.scriptRecover(.gated(gate, then: .removed))
        let automatic = Task { try await h.coordinator.recoverOwedLeases(profileID: id) }
        #expect(await eventually { gate.arrivedCount == 1 })
        try await h.coordinator.deleteProfile(id: id)
        gate.open()
        try await automatic.value
        // Which of the two the automatic call had asked for first is not fixed.
        #expect(Self.recovers(h, id, first) + Self.recovers(h, id, second) == 3)
        #expect(try await h.profileStore.leaseIntents().isEmpty)
    }
}
