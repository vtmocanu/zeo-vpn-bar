import Foundation
import Testing
import VPNCore
@testable import ProfileStore

/// Manifest schema v2 cannot hold the client identity step; the v3 schema
/// adds it. Until then, recording it must fail without touching the store.
@Suite("ProfileStore: the client identity cleanup step before manifest v3")
struct ClientIdentityStepTests {
    @Test
    func aVersionTwoManifestRefusesTheStepAndTheStoreStaysIntact() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Kept"))
        let id = try #require(ProfileID(rawValue: Fixtures.idA))
        let step = CleanupStep.removeClientIdentity(identity: ClientIdentityID(), status: .pending)

        var manifest = CleanupManifest()
        manifest.record(profileID: id, steps: [step])
        #expect(throws: EncodingError.self) { _ = try CleanupManifestCodec.encode(manifest) }

        await #expect(throws: (any Error).self) {
            try await store.deleteProfile(id: id, cleanupSteps: [step])
        }
        #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idA])
        #expect(try await store.cleanupEntries().isEmpty)
        let reloaded = ProfileStore(paths: files.paths)
        try await reloaded.load()
        #expect(try await reloaded.profiles().map(\.id.rawValue) == [Fixtures.idA])
        #expect(try await reloaded.cleanupEntries().isEmpty)
    }
}
