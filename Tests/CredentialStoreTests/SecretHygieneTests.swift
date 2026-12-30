import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import CredentialStore

// A value that WOULD leak, to prove the scans below are non-vacuous.
private struct LeakyError: Error {
    let secret: String
}

@Test
func deepDumpAndSentinelScanActuallyDetectLeaks() {
    // Positive controls: if a secret were present, both the string scan and the
    // reflective dump would catch it. This guards against a vacuous "0 leaks".
    #expect(containsSentinel("noise \(SentinelSecret.text) noise"))
    #expect(containsSentinel(deepDump(LeakyError(secret: SentinelSecret.text))))
    #expect(containsSentinel(deepDump(CredentialReadOutcomeStandIn(secret: SentinelSecret.text))))
    // And a value that never held the secret does not match.
    #expect(!containsSentinel(deepDump(CredentialStoreError.keychainFailure(status: -25293))))
}

// A stand-in mirroring how an associated value would surface, used only by the
// positive control above.
private struct CredentialReadOutcomeStandIn {
    let secret: String
}

@Test
func credentialStoreErrorsCarryNoSecret() {
    let errors: [CredentialStoreError] = [
        .persistenceForbidden,
        .duplicateItem,
        .itemNotFound,
        .interactionNotAllowed,
        .keychainFailure(status: injectedFailureStatus),
    ]
    for error in errors {
        #expect(!containsSentinel(deepDump(error)))
    }
}

@Test
func persistenceWarningOutcomeCarriesNoSecretEvenThoughASecretWasInFlight() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()

    try await store.stageCandidate(
        profileID: profile, descriptor: try Fixtures.descriptor(),
        attemptID: try Fixtures.attemptID(), binding: try Fixtures.binding(), secret: SentinelSecret.make(), remember: true
    )
    backend.setWriteFailure(injectedFailureStatus)
    let outcome = await store.commitOnAuthenticationSuccess(profileID: profile, slotID: slot, attemptID: try Fixtures.attemptID())

    // The outcome reports only a numeric status; the staged secret never rides
    // along into the result surfaced to callers.
    #expect(!containsSentinel(deepDump(outcome)))
    #expect(outcome == .persistenceWarning(status: injectedFailureStatus))
}

@Test
func thrownPersistenceForbiddenErrorCarriesNoSecret() async throws {
    let store = CredentialStore(backend: InMemoryCredentialBackend())
    let forbidden = try Fixtures.descriptor(slot: "one-time-code", persistence: .forbidden, label: "One-time code")
    do {
        try await store.save(profileID: try Fixtures.profileID(), descriptor: forbidden, binding: try Fixtures.binding(), secret: SentinelSecret.make())
        Issue.record("expected persistenceForbidden to be thrown")
    } catch {
        #expect(!containsSentinel(deepDump(error)))
    }
}

@Test
func loadedSecretRedactsInsteadOfDescribingItsBytes() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    let slot = try Fixtures.slotID()
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())

    let outcome = try await store.loadSecret(profileID: profile, slotID: slot, binding: try Fixtures.binding())
    switch consume outcome {
    case .found(let found):
        // The only textual view of the secret is the fixed redaction constant.
        #expect(found.redactedSummary == "<redacted>")
        #expect(!containsSentinel(found.redactedSummary))
        // The bytes themselves are still the real secret (round-trip intact).
        #expect(found.withUnsafeBytes { Array($0) } == SentinelSecret.bytes)
    case .absent:
        Issue.record("expected the saved secret, got absent")
    case .savedForOtherServer:
        Issue.record("the item was saved for these servers")
    case .savedWithoutServer:
        Issue.record("the item was saved for these servers")
    case .waitingForCredentialAccess:
        Issue.record("expected the saved secret, got waiting")
    }
}

@Test
func operationLogRecordsOnlyNonSecretAccountIdentifiers() async throws {
    let backend = InMemoryCredentialBackend()
    let store = CredentialStore(backend: backend)
    let profile = try Fixtures.profileID()
    try await store.save(profileID: profile, descriptor: try Fixtures.descriptor(), binding: try Fixtures.binding(), secret: SentinelSecret.make())
    _ = try await store.loadSecret(profileID: profile, slotID: try Fixtures.slotID(), binding: try Fixtures.binding())

    // The backend log (a diagnostic surface) records accounts, never secrets.
    #expect(!containsSentinel(deepDump(backend.operations)))
}
