import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import CredentialStore

@Test
func stagingWithRememberIsPendingReplacementAndNotYetPersisted() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    let state = try await store.stageCandidate(
        profileID: profile,
        descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(),
        binding: try Fixtures.binding(),
        secret: SentinelSecret.make(),
        remember: true
    )
    #expect(state == .pendingReplacement)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .pendingReplacement)
    // Staging never writes the Keychain.
    #expect(backend.itemCount == 0)
    #expect(!backend.operations.contains(.add(account: try Fixtures.key().account)))
}

@Test
func memoryOnlyCandidateIsNeverPersistedOnCommit() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    let state = try await store.stageCandidate(
        profileID: profile,
        descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(),
        binding: try Fixtures.binding(),
        secret: SentinelSecret.make(),
        remember: false
    )
    #expect(state == .memoryOnly)

    let outcome = await store.commitOnAuthenticationSuccess(
        profileID: profile,
        slotID: slot,
        attemptID: try Fixtures.attemptID()
    )
    #expect(outcome == .notPersistedMemoryOnly)
    #expect(backend.itemCount == 0)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .absent)
}

@Test
func matchingAuthSuccessCommitsAndReplacesInPlaceNeverDeleteAndReadd() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    // First save creates the item via add.
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: secret("first"))

    // Replacement through the attempt-scoped flow.
    try await store.stageCandidate(
        profileID: profile,
        descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(),
        binding: try Fixtures.binding(),
        secret: secret("second"),
        remember: true
    )
    let outcome = await store.commitOnAuthenticationSuccess(
        profileID: profile,
        slotID: slot,
        attemptID: try Fixtures.attemptID()
    )
    #expect(outcome == .saved)
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("second".utf8))
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .saved)

    // The replacement used update, not delete-and-re-add.
    let account = try Fixtures.key().account
    #expect(backend.operations.contains(.update(account: account)))
    #expect(!backend.operations.contains(.delete(account: account)))
    #expect(backend.itemCount == 1)
}

@Test
func staleAuthSuccessIsIgnoredAndDoesNotOverwriteSavedValue() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()
    let attempt1 = try Fixtures.attemptID(Fixtures.attempt1)
    let attempt2 = try Fixtures.attemptID(Fixtures.attempt2)

    // Establish a known saved value through attempt 1.
    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: attempt1, binding: try Fixtures.binding(), secret: secret("known"), remember: true
    )
    #expect(await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: attempt1) == .saved)

    // A new replacement is staged under attempt 2.
    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: attempt2, binding: try Fixtures.binding(), secret: secret("replacement"), remember: true
    )

    // A STALE success for attempt 1 must be ignored; the saved value is untouched.
    let stale = await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: attempt1)
    #expect(stale == .ignoredStaleAttempt)
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("known".utf8))

    // Positive control: the MATCHING success for attempt 2 does commit, proving
    // the ignore above was the attempt check and not a dead commit path.
    let matching = await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: attempt2)
    #expect(matching == .saved)
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("replacement".utf8))
}

@Test
func commitWithNoCandidateReportsNoCandidate() async throws {
    let store = CredentialStore(backend: InMemoryCredentialBackend())
    let outcome = await store.commitOnAuthenticationSuccess(
        profileID: try Fixtures.profileID(),
        slotID: try Fixtures.slotID(),
        attemptID: try Fixtures.attemptID()
    )
    #expect(outcome == .noCandidate)
}

@Test
func discardingCandidateIgnoresStaleAttemptAndLeavesSavedValueIntact() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()
    let attempt1 = try Fixtures.attemptID(Fixtures.attempt1)
    let attempt2 = try Fixtures.attemptID(Fixtures.attempt2)

    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: secret("saved"))
    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: attempt2, binding: try Fixtures.binding(), secret: secret("candidate"), remember: true
    )

    // Discarding a DIFFERENT attempt must not drop attempt 2's candidate.
    await store.discardCandidate(profileID: profile, slotID: slot, attemptID: attempt1)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .pendingReplacement)

    // Discarding the owning attempt drops the candidate; the saved item remains.
    await store.discardCandidate(profileID: profile, slotID: slot, attemptID: attempt2)
    #expect(try await store.currentState(profileID: profile, slotID: slot, binding: try Fixtures.binding()) == .saved)
    #expect(try await readBytes(store, profile: profile, slot: slot) == Array("saved".utf8))
}
