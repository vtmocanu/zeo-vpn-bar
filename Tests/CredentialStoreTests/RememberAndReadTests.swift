import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import CredentialStore

@Test
func rememberDefaultsOffSoAbsentSlotHasNoItem() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let state = try await store.currentState(profileID: try Fixtures.profileID(), slotID: try Fixtures.slotID(), binding: try Fixtures.binding())
    #expect(state == .absent)
    #expect(backend.itemCount == 0)
}

@Test
func directSaveRemembersAndReadsBackTheSameBytes() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())

    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .saved)
    #expect(try await readBytes(store, profile: profile, slot: slot) == SentinelSecret.bytes)
    #expect(backend.itemCount == 1)
    // The account is keyed by profile UUID and slot ID, never a display name.
    #expect(backend.storedAccounts == ["\(profile.rawValue):\(slot.rawValue)"])
}

@Test
func loadReturnsAbsentWhenNothingSaved() async throws {
    let store = CredentialStore(backend: InMemoryCredentialBackend())
    let outcome = try await store.loadSecret(profileID: try Fixtures.profileID(), slotID: try Fixtures.slotID(), binding: try Fixtures.binding())
    switch consume outcome {
    case .absent: break
    case .found: Issue.record("expected absent, got found")
    case .savedForOtherServer:
        Issue.record("the item was saved for these servers")
    case .savedWithoutServer:
        Issue.record("the item was saved for these servers")
    case .waitingForCredentialAccess: Issue.record("expected absent, got waiting")
    }
}

@Test
func lockedKeychainReadWaitsAndIsNotAnAuthFailureAndLeavesItemIntact() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())

    backend.setReadLocked(true)
    let outcome = try await store.loadSecret(profileID: profile, slotID: slot, binding: try Fixtures.binding())
    switch consume outcome {
    case .savedForOtherServer:
        Issue.record("the item was saved for these servers")
    case .savedWithoutServer:
        Issue.record("the item was saved for these servers")
    case .waitingForCredentialAccess: break
    case .found: Issue.record("locked read must not return the secret")
    case .absent: Issue.record("locked read must not report absent")
    }

    // The saved item was never modified by the locked read.
    #expect(backend.itemCount == 1)
    #expect(backend.storedBytes(try Fixtures.key()) == SentinelSecret.bytes)

    // Positive control: once unlocked, the same read succeeds.
    backend.setReadLocked(false)
    #expect(try await readBytes(store, profile: profile, slot: slot) == SentinelSecret.bytes)
}

@Test
func renameIndependenceIsStructuralBecauseIdentityIsUUIDPlusSlot() async throws {
    // The item key derives only from ProfileID and CredentialSlotID; no display
    // name enters it, so a rename (a name-only change) cannot move the item.
    let key = try Fixtures.key()
    #expect(key.account == "\(Fixtures.profileA):login-password")
}
