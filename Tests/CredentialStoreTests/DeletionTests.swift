import Foundation
import Testing
import VPNCore
@testable import CredentialStore

@Test
func forgetRemovesTheSavedItemAndReportsRemoved() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), secret: SentinelSecret.make())

    let outcome = await store.forget(profileID: profile, slotID: slot)
    #expect(outcome == .removed)
    #expect(outcome.isConfirmedGone)
    #expect(backend.itemCount == 0)
    #expect(try await store.currentState(profileID: profile, slotID: slot) == .absent)
}

@Test
func forgetIsIdempotentAndReportsAlreadyAbsentWhenNothingSaved() async throws {
    let store = CredentialStore(backend: InMemoryCredentialBackend())
    let outcome = await store.forget(profileID: try Fixtures.profileID(), slotID: try Fixtures.slotID())
    #expect(outcome == .alreadyAbsent)
    #expect(outcome.isConfirmedGone)
}

@Test
func forgetFailureDoesNotClaimSuccessAndStaysVisibleAndRetryable() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), secret: SentinelSecret.make())

    backend.setDeleteFailure(injectedFailureStatus)
    let failed = await store.forget(profileID: profile, slotID: slot)
    #expect(failed == .failed(status: injectedFailureStatus, retryable: true))
    #expect(!failed.isConfirmedGone)
    // The remembered state stays visible and retryable; the item is still there.
    #expect(try await store.currentState(profileID: profile, slotID: slot) == .deletionPending)
    #expect(backend.itemCount == 1)

    // Positive control: once the Keychain recovers, retry confirms removal.
    backend.setDeleteFailure(nil)
    let retried = await store.forget(profileID: profile, slotID: slot)
    #expect(retried == .removed)
    #expect(try await store.currentState(profileID: profile, slotID: slot) == .absent)
}

@Test
func purgeRemovesAllSlotsForOneProfileOnlyAndIsIdempotent() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profileA = try Fixtures.profileID(Fixtures.profileA)
    let profileB = try Fixtures.profileID(Fixtures.profileB)

    try await store.save(profileID: profileA, descriptor: try Fixtures.descriptor(slot: "login-password"), secret: secret("a1"))
    try await store.save(profileID: profileA, descriptor: try Fixtures.descriptor(slot: "certificate-passphrase", kind: .passphrase, label: "Certificate passphrase"), secret: secret("a2"))
    try await store.save(profileID: profileB, descriptor: try Fixtures.descriptor(slot: "login-password"), secret: secret("b1"))

    let outcome = await store.purge(profileID: profileA)
    #expect(outcome == .removed)
    #expect(outcome.isConfirmedGone)

    // Only profile A's items were removed; profile B is untouched.
    #expect(backend.storedAccounts == ["\(profileB.rawValue):login-password"])
    #expect(try await readBytes(store, profile: profileB, slot: try Fixtures.slotID()) == Array("b1".utf8))

    // Idempotent: a second purge is a no-op success.
    #expect(await store.purge(profileID: profileA) == .alreadyAbsent)
}

@Test
func purgeAlsoDropsInFlightCandidatesForTheProfile() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(), secret: SentinelSecret.make(), remember: true
    )
    #expect(try await store.currentState(profileID: profile, slotID: slot) == .pendingReplacement)

    _ = await store.purge(profileID: profile)
    #expect(try await store.currentState(profileID: profile, slotID: slot) == .absent)
}

@Test
func deletionReturnsOutcomesOnlyAndCredentialStoreOwnsNoProfileState() async throws {
    // CredentialStore has no reference to profile persistence: it returns
    // idempotent outcomes and the caller (the runtime coordinator) advances the
    // ProfileStore-owned cleanup manifest. This is enforced structurally by the
    // module graph (CredentialStore depends on VPNCore only), and behaviourally
    // here: a full delete lifecycle mutates only the injected backend.
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()

    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), secret: SentinelSecret.make())
    #expect(backend.itemCount == 1)
    let outcome = await store.purge(profileID: profile)
    #expect(outcome == .removed)
    #expect(backend.itemCount == 0)
}
