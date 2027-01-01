import CredentialStore
import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import VPNRuntime

/// Keeps the credential store busy, so that a remembered submit stays between
/// its two halves until the test lets go. Bounded: it lets go by itself.
private final class BusyBackend: CredentialBackend, @unchecked Sendable {
    let memory = InMemoryCredentialBackend()
    private let condition = NSCondition()
    private let busyKey: CredentialItemKey
    private var entered = false, released = false

    init(busyOn key: CredentialItemKey) { busyKey = key }

    var isBusy: Bool { condition.withLock { entered && !released } }
    func letGo() {
        condition.withLock {
            released = true
            condition.broadcast()
        }
    }

    func exists(_ key: CredentialItemKey) throws -> Bool { try memory.exists(key) }
    func match(_ key: CredentialItemKey, _ binding: CredentialBinding) throws -> CredentialBindingMatch? {
        if key == busyKey {
            let limit = Date().addingTimeInterval(20)
            condition.withLock {
                entered = true
                while !released, condition.wait(until: limit) {}
                released = true
            }
        }
        return try memory.match(key, binding)
    }
    func copy(_ key: CredentialItemKey, for binding: CredentialBinding) throws -> CredentialReadOutcome {
        try memory.copy(key, for: binding)
    }
    func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        try memory.add(key, secret: secret, binding: binding)
    }
    func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        try memory.update(key, secret: secret, binding: binding)
    }
    func slots(forProfile profileID: ProfileID) throws -> [CredentialSlotID] { try memory.slots(forProfile: profileID) }
    func delete(_ key: CredentialItemKey) throws -> Bool { try memory.delete(key) }
    func deleteAll(forProfile profileID: ProfileID) throws -> Int { try memory.deleteAll(forProfile: profileID) }
}

/// A claim while the remembered password of its submission is being staged.
@Suite("Credential prompt claims during staging", .offCooperativePool, .timeLimit(.minutes(1)))
struct PromptClaimStagingTests {
    private static let second = FakeEngineAdapter.certificatePassphrase
    private static let both: Set<CredentialSlotID> = [login, second]

    private struct Staged {
        let h: RuntimeHarness, runtime: ProfileRuntime, store: CredentialStore, backend: BusyBackend
        let id: ProfileID, attempt: AttemptID, claim: PromptClaim
        let submit: Task<Void, any Error>, busy: Task<Void, any Error>
    }

    /// A prompt for two slots, claimed, with the first one's remembered submit
    /// held in the store.
    private static func staged() async throws -> Staged {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [login, second])
        let backend = BusyBackend(busyOn: CredentialItemKey(profileID: RuntimeFixtures.idB, slotID: login))
        let store = CredentialStore(backend: backend)
        let runtime = ProfileRuntime(profileID: a.id, dependencies: RuntimeDependencies(
            profileStore: h.profileStore, credentialStore: store, helper: h.helper,
            clock: h.clock, timeouts: .default, observer: nil
        ))
        let attempt = try await runtime.connect(profile: a, adapter: h.adapter, signIn: h.adapter.plainSignIn(a), promptingFor: [])
        let claim = try await runtime.claimPrompt(attemptID: attempt, displayed: both)

        let binding = CredentialBinding(profile: a)
        let busy = offPoolTask { _ = try await store.currentState(profileID: RuntimeFixtures.idB, slotID: login, binding: binding) }
        #expect(await eventually { backend.isBusy })
        let submit = offPoolTask {
            try await runtime.submitCredential(
                attemptID: attempt, slotID: login, secret: SecretBytes(copying: RuntimeFixtures.secretA),
                remember: true, claim: claim
            )
        }
        #expect(await eventually { await runtime.isStaging })
        return Staged(h: h, runtime: runtime, store: store, backend: backend, id: a.id, attempt: attempt,
                      claim: claim, submit: submit, busy: busy)
    }

    @Test("a claim released during staging does not let another submission in until staging is done")
    func releasedDuringStaging() async throws {
        let s = try await Self.staged()
        defer { s.backend.letGo() }
        await s.runtime.releasePrompt(attemptID: s.attempt, claim: s.claim)
        await #expect(throws: RuntimeError.promptBeingAnswered) {
            _ = try await s.runtime.claimPrompt(attemptID: s.attempt, displayed: Self.both)
        }
        // Nor one without a claim, nor the released claim itself.
        for (claim, refusal) in [(nil, RuntimeError.promptBeingAnswered), (s.claim, .stalePrompt)] as [(PromptClaim?, RuntimeError)] {
            await #expect(throws: refusal) {
                try await s.runtime.submitCredential(
                    attemptID: s.attempt, slotID: Self.second, secret: SecretBytes(copying: RuntimeFixtures.secretA),
                    remember: false, claim: claim
                )
            }
        }
        #expect(s.backend.isBusy)
        s.backend.letGo()
        try await s.submit.value
        try await s.busy.value

        let next = try await s.runtime.claimPrompt(attemptID: s.attempt, displayed: [Self.second])
        try await s.runtime.submitCredential(
            attemptID: s.attempt, slotID: Self.second, secret: SecretBytes(copying: RuntimeFixtures.secretA),
            remember: false, claim: next
        )
        #expect(s.h.adapter.session(for: s.attempt) != nil)
        await s.runtime.disconnect()
    }

    @Test("Cancel during staging ends the attempt, refuses the submit and leaves no candidate")
    func cancelledDuringStaging() async throws {
        let s = try await Self.staged()
        defer { s.backend.letGo() }
        try await s.runtime.cancelCredentialPrompt(attemptID: s.attempt)
        #expect(await s.runtime.state == .failed(.userCancelled))
        #expect(s.backend.isBusy)
        s.backend.letGo()
        await #expect(throws: RuntimeError.staleAttempt) { try await s.submit.value }
        try await s.busy.value
        #expect(try await s.store.currentState(profileID: s.id, slotID: login, binding: s.h.binding(s.id)) == .absent)
        #expect(s.h.adapter.sessions.isEmpty)
    }
}
