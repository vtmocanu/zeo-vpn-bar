import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private func loginSlot() throws -> CredentialSlotID {
    try #require(CredentialSlotID(rawValue: "login-password"))
}

private func operation() throws -> OperationReference {
    try #require(OperationReference(rawValue: Fixtures.operationID))
}

private func profileID(_ raw: String) throws -> ProfileID {
    try #require(ProfileID(rawValue: raw))
}

@Test
func deleteIsTombstoneFirstAndHidesProfile() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let store = ProfileStore(paths: files.paths)
    try await store.load()

    try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))
    try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "Survivor", backend: .openVPN))

    let steps: [CleanupStep] = [
        .credentialSweep(slot: try loginSlot(), status: .pending),
        .helperLeaseRecover(operation: try operation(), status: .pending),
    ]
    try await store.deleteProfile(id: try profileID(Fixtures.idA), cleanupSteps: steps)

    #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idB])
    #expect(try await store.pendingCleanups().map(\.profileID.rawValue) == [Fixtures.idA])
}

@Test
func manifestPersistsAndAdvancesAcrossReloads() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))

    let steps: [CleanupStep] = [
        .credentialSweep(slot: try loginSlot(), status: .pending),
        .helperLeaseRecover(operation: try operation(), status: .pending),
    ]
    try await store.deleteProfile(id: try profileID(Fixtures.idA), cleanupSteps: steps)
    try await store.markCleanupStep(profileID: try profileID(Fixtures.idA), index: 0, status: .completed)

    // Reload proves the manifest is durable and the advance was persisted.
    let reloaded = ProfileStore(paths: files.paths)
    try await reloaded.load()
    let entries = try await reloaded.cleanupEntries()
    #expect(entries.count == 1)
    let expected: [CleanupStep] = [
        .credentialSweep(slot: try loginSlot(), status: .completed),
        .helperLeaseRecover(operation: try operation(), status: .pending),
    ]
    #expect(entries.first?.steps == expected)

    try await reloaded.removeCleanupEntry(profileID: try profileID(Fixtures.idA))
    let cleared = ProfileStore(paths: files.paths)
    try await cleared.load()
    #expect(try await cleared.cleanupEntries().isEmpty)
}

@Test
func tombstonedButPresentProfileIsHiddenAndResumable() async throws {
    // Simulate a crash between persisting the tombstone and removing the
    // profile: both A and B remain in the catalog while A is tombstoned.
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let a = try Fixtures.profile(id: Fixtures.idA, name: "Crashed mid-delete")
    let b = try Fixtures.profile(id: Fixtures.idB, name: "Survivor", backend: .openVPN)
    try files.writeProfiles(try ProfilesCodec.encode(Fixtures.catalog(a, b)))

    var manifest = CleanupManifest()
    manifest.record(profileID: a.id, steps: [.credentialSweep(slot: nil, status: .pending)])
    try files.writeManifest(try CleanupManifestCodec.encode(manifest))

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idB])
    #expect(try await store.pendingCleanups().map(\.profileID.rawValue) == [Fixtures.idA])
}

@Test
func manifestContainsOnlyAllowlistedSecretFreeKeys() throws {
    var manifest = CleanupManifest()
    manifest.record(
        profileID: try profileID(Fixtures.idA),
        steps: [
            .credentialSweep(slot: try loginSlot(), status: .pending),
            .credentialSweep(slot: nil, status: .completed),
            .helperLeaseRecover(operation: try operation(), status: .failed(retryable: true, code: 7)),
        ]
    )

    let data = try CleanupManifestCodec.encode(manifest)
    let tree = try JSONScanner.parse(data, maxDepth: 16)
    let keys = collectKeys(tree)

    #expect(keys.isSubset(of: ManifestContract.allObjectKeys))

    // No profile-content or extension-payload field may appear. (Slot IDs are
    // non-secret descriptors, so a slot id such as "login-password" is allowed.)
    let text = String(decoding: data, as: UTF8.self)
    for forbidden in ["displayName", "host", "endpoints", "backend", "payload"] {
        #expect(!text.contains(forbidden))
    }
}

@Test
func corruptManifestIsSurfacedNotResetSilently() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    try files.writeManifest(Data("{not a manifest".utf8))

    let store = ProfileStore(paths: files.paths)
    await #expect(throws: ProfileStoreError.manifestCorrupt) {
        try await store.load()
    }
}

private func collectKeys(_ value: JSONValue) -> Set<String> {
    switch value {
    case .object(let object):
        var keys = Set(object.keys)
        for nested in object.values { keys.formUnion(collectKeys(nested)) }
        return keys
    case .array(let array):
        var keys = Set<String>()
        for nested in array { keys.formUnion(collectKeys(nested)) }
        return keys
    default:
        return []
    }
}
