import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import CredentialStore

@Test
func persistenceFailureAfterAuthSuccessRetainsPreviousItemAndWarns() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    // A previous value is already saved.
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: secret("previous"))

    // Stage a replacement, then make the Keychain write fail.
    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(), binding: try Fixtures.binding(), secret: secret("replacement"), remember: true
    )
    backend.setWriteFailure(injectedFailureStatus)

    let outcome = await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: try Fixtures.attemptID())
    #expect(outcome == .persistenceWarning(status: injectedFailureStatus))
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .persistenceWarning)

    // Connection result and persistence result stay distinct: the PREVIOUS item
    // is retained intact despite the warning.
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("previous".utf8))
}

@Test
func retryPersistenceSucceedsAfterTheKeychainRecovers() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: secret("previous"))
    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(), binding: try Fixtures.binding(), secret: secret("replacement"), remember: true
    )

    backend.setWriteFailure(injectedFailureStatus)
    #expect(await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: try Fixtures.attemptID())
        == .persistenceWarning(status: injectedFailureStatus))

    // The candidate is retained for retry; once the Keychain recovers, retry saves.
    backend.setWriteFailure(nil)
    let retry = await store.retryPersistence(profileID: profile, slotID: slot, attemptID: try Fixtures.attemptID())
    #expect(retry == .saved)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .saved)
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("replacement".utf8))
    // Replacement stayed in place: update was used, never delete-and-re-add.
    let account = try Fixtures.key().account
    #expect(!backend.operations.contains(.delete(account: account)))
}
