import CredentialStoreTestSupport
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
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())

    let outcome = await store.forget(profileID: profile, slotID: slot)
    #expect(outcome == .removed)
    #expect(outcome.isConfirmedGone)
    #expect(backend.itemCount == 0)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .absent)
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
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())

    backend.setDeleteFailure(injectedFailureStatus)
    let failed = await store.forget(profileID: profile, slotID: slot)
    #expect(failed == .failed(status: injectedFailureStatus, retryable: true))
    #expect(!failed.isConfirmedGone)
    // The remembered state stays visible and retryable; the item is still there.
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .deletionPending)
    #expect(backend.itemCount == 1)

    // Positive control: once the Keychain recovers, retry confirms removal.
    backend.setDeleteFailure(nil)
    let retried = await store.forget(profileID: profile, slotID: slot)
    #expect(retried == .removed)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .absent)
}

@Test
func purgeRemovesAllSlotsForOneProfileOnlyAndIsIdempotent() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profileA = try Fixtures.profileID(Fixtures.profileA)
    let profileB = try Fixtures.profileID(Fixtures.profileB)

    try await store.save(profileID: profileA, descriptor: try Fixtures.descriptor(slot: "login-password"), binding: try Fixtures.binding(), secret: secret("a1"))
    try await store.save(profileID: profileA, descriptor: try Fixtures.descriptor(slot: "certificate-passphrase", kind: .passphrase, label: "Certificate passphrase"), binding: try Fixtures.binding(), secret: secret("a2"))
    try await store.save(profileID: profileB, descriptor: try Fixtures.descriptor(slot: "login-password"), binding: try Fixtures.binding(), secret: secret("b1"))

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
        attemptID: try Fixtures.attemptID(), binding: try Fixtures.binding(), secret: SentinelSecret.make(), remember: true
    )
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .pendingReplacement)

    _ = await store.purge(profileID: profile)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .absent)
}

@Test
func commitAfterAFailedForgetClearsTheStaleDeletionPendingMarker() async throws {
    // Regression (W1): a failed deletion leaves `.deletionPending`; a later
    // attempt-scoped commit that writes a new value must clear that stale marker
    // so `currentState` reports `.saved`, matching the durable backend value.
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: secret("v1"))

    // Forget fails: the marker is set and the item is retained.
    backend.setDeleteFailure(injectedFailureStatus)
    #expect(await store.forget(profileID: profile, slotID: slot) == .failed(status: injectedFailureStatus, retryable: true))
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .deletionPending)
    backend.setDeleteFailure(nil)

    // Re-enter, stage a replacement, and commit on a matching auth success.
    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(), binding: try Fixtures.binding(), secret: secret("v2"), remember: true
    )
    #expect(await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: try Fixtures.attemptID()) == .saved)

    // Backend holds the new value and the state agrees — no lingering pending.
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("v2".utf8))
    #expect(backend.itemCount == 1)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .saved)
}

@Test
func purgeMutatesOnlyTheInjectedBackend() async throws {
    // That CredentialStore never writes profile state is guaranteed STRUCTURALLY:
    // the module depends on VPNCore only and holds no ProfileStore seam, so it
    // cannot advance the ProfileStore-owned cleanup manifest — the caller (the
    // runtime coordinator) does that from the returned outcome. This test asserts
    // only what a body can: a purge mutates the injected backend and nothing else
    // is observable through the store.
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()

    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())
    #expect(backend.itemCount == 1)
    let outcome = await store.purge(profileID: profile)
    #expect(outcome == .removed)
    #expect(backend.itemCount == 0)
}
