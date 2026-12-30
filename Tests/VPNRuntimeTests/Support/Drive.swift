import CredentialStore
import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
import VPNRuntime

let login = FakeEngineAdapter.loginPassword

extension RuntimeHarness {
    /// Saves `saved` for the login slot, connects, and drives the fake to
    /// `connected`. Requires a harness declaring only the login slot.
    func connectToConnected(
        _ id: ProfileID,
        saved: [UInt8],
        sourceLocation: SourceLocation = #_sourceLocation
    ) async throws -> (AttemptID, FakeEngineSession) {
        try await saveCredential(saved, profileID: id, slot: login)
        let attempt = try await coordinator.connect(profileID: id)
        let session = try #require(adapter.session(for: attempt), sourceLocation: sourceLocation)
        session.emit(.authenticated)
        session.emit(.connected)
        let reached = await awaitState(id) { $0 == .connected(attempt) }
        #expect(reached, sourceLocation: sourceLocation)
        return (attempt, session)
    }

    /// Whether the saved item for (profile, slot) equals `expected`, compared
    /// inside the scoped borrow without copying the bytes out.
    func savedValueEquals(_ expected: [UInt8], profileID: ProfileID, slot: CredentialSlotID) async throws -> Bool {
        let outcome = try await credentialStore.loadSecret(
            profileID: profileID, slotID: slot, binding: binding(profileID)
        )
        switch consume outcome {
        case .found(let secret):
            return secret.withUnsafeBytes { $0.elementsEqual(expected) }
        case .absent:
            return false
        case .savedForOtherServer:
            return false
        case .savedWithoutServer:
            return false
        case .waitingForCredentialAccess:
            return false
        }
    }

    func intents() async throws -> [OperationIDString] {
        try await profileStore.leaseIntents().map(\.operation.rawValue)
    }

    func writeOperations() -> [InMemoryCredentialBackend.Operation] {
        backend.operations.filter { operation in
            switch operation {
            case .add, .update, .delete, .deleteAll: return true
            case .exists, .copy: return false
            }
        }
    }
}

typealias OperationIDString = String

/// Real-time settle for events that must be observed as ignored: gives the
/// consumer task time to deliver them.
func settle() async {
    try? await Task.sleep(for: .milliseconds(50))
}
