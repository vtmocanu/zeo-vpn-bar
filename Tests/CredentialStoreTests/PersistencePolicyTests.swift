import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import CredentialStore

// A forbidden-persistence slot models transient secrets (one-time codes,
// approval responses, session cookies) that must never be remembered.

@Test
func directSaveIsRefusedForAForbiddenSlot() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let forbidden = try Fixtures.descriptor(slot: "one-time-code", persistence: .forbidden, label: "One-time code")

    await #expect(throws: CredentialStoreError.persistenceForbidden) {
        try await store.save(profileID: try Fixtures.profileID(), descriptor: forbidden, binding: try Fixtures.binding(), secret: SentinelSecret.make())
    }
    #expect(backend.itemCount == 0)
}

@Test
func stagingWithRememberIsRefusedForAForbiddenSlot() async throws {
    let store = CredentialStore(backend: InMemoryCredentialBackend())
    let forbidden = try Fixtures.descriptor(slot: "one-time-code", persistence: .forbidden, label: "One-time code")

    await #expect(throws: CredentialStoreError.persistenceForbidden) {
        try await store.stageCandidate(
            profileID: try Fixtures.profileID(),
            descriptor: forbidden,
            attemptID: try Fixtures.attemptID(),
            binding: try Fixtures.binding(),
            secret: SentinelSecret.make(),
            remember: true
        )
    }
}

@Test
func memoryOnlyStagingIsAllowedForAForbiddenSlotButNeverPersists() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let forbidden = try Fixtures.descriptor(slot: "one-time-code", persistence: .forbidden, label: "One-time code")
    let slot = forbidden.id

    // Memory-only is fine even for a forbidden slot (it is never written).
    let state = try await store.stageCandidate(
        profileID: profile, descriptor: forbidden,
        attemptID: try Fixtures.attemptID(), binding: try Fixtures.binding(), secret: SentinelSecret.make(), remember: false
    )
    #expect(state == .memoryOnly)

    let outcome = await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: try Fixtures.attemptID())
    #expect(outcome == .notPersistedMemoryOnly)
    #expect(backend.itemCount == 0)

    // Positive control: the same staging with an ALLOWED slot does persist on
    // commit, proving the memory-only path above is the remember flag at work.
    let allowed = try Fixtures.descriptor()
    try await store.stageCandidate(
        profileID: profile, descriptor: allowed,
        attemptID: try Fixtures.attemptID(Fixtures.attempt2), binding: try Fixtures.binding(), secret: SentinelSecret.make(), remember: true
    )
    #expect(await store.commitOnAuthenticationSuccess(profileID: profile, slotID: allowed.id, attemptID: try Fixtures.attemptID(Fixtures.attempt2)) == .saved)
    #expect(backend.itemCount == 1)
}
