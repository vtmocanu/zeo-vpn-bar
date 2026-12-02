import Foundation
import Testing
import StrictJSON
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
func tombstonedButPresentProfileIsHiddenThenStaysGoneAfterCleanup() async throws {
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

    // Hidden while present-and-tombstoned, and cleanup resumes.
    #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idB])
    #expect(try await store.pendingCleanups().map(\.profileID.rawValue) == [Fixtures.idA])

    // Complete cleanup: the completion side removes the still-present profile.
    try await store.markCleanupStep(profileID: a.id, index: 0, status: .completed)
    try await store.removeCleanupEntry(profileID: a.id)
    #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idB])

    // And it stays gone across a reload — no resurrection.
    let reloaded = ProfileStore(paths: files.paths)
    try await reloaded.load()
    #expect(try await reloaded.profiles().map(\.id.rawValue) == [Fixtures.idB])
    #expect(try await reloaded.cleanupEntries().isEmpty)
}

@Test
func corruptManifestLeavesProfilesUsableAndIsRestorable() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    // Seed a store with a valid manifest and manifest backup.
    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))
    try await seed.upsert(Fixtures.profile(id: Fixtures.idB, name: "Survivor", backend: .openVPN))
    try await seed.deleteProfile(
        id: try profileID(Fixtures.idA),
        cleanupSteps: [.credentialSweep(slot: nil, status: .pending)]
    )

    // Corrupt the manifest only.
    let corrupt = Data("{not a manifest".utf8)
    try files.writeManifest(corrupt)

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    // Healthy profiles remain fully usable; only the manifest is in recovery.
    #expect(await store.state == .ready)
    #expect(await store.manifestState == .recovery)
    #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idB])
    // The corrupt manifest is preserved byte-for-byte (load never wrote it).
    #expect(try Data(contentsOf: files.paths.manifestFile) == corrupt)

    // Restore reinstates the persisted cleanup entry.
    try await store.restoreManifestFromBackup()
    #expect(await store.manifestState == .ready)
    #expect(try await store.cleanupEntries().map(\.profileID.rawValue) == [Fixtures.idA])
}

@Test
func manifestRestoreRetainsTheCorruptOriginalByteForByte() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))
    try await seed.deleteProfile(
        id: try profileID(Fixtures.idA),
        cleanupSteps: [.credentialSweep(slot: nil, status: .pending)]
    )
    let corrupt = Data("{\"sentinel\":\"corrupt-manifest-7c31\",".utf8)
    try files.writeManifest(corrupt)

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    #expect(await store.manifestState == .recovery)
    try await store.restoreManifestFromBackup()
    #expect(await store.manifestState == .ready)

    let installed = try Data(contentsOf: files.paths.manifestFile)
    #expect(installed != corrupt)
    let retained = try FileManager.default
        .contentsOfDirectory(at: files.paths.storeDirectory, includingPropertiesForKeys: nil)
        .filter { $0.lastPathComponent != files.paths.manifestFile.lastPathComponent }
        .filter { (try? Data(contentsOf: $0)) == corrupt }
    #expect(retained.count == 1)
}

@Test
func retainedCorruptManifestCanBeRemovedInTheSameSessionOnly() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))
    try await seed.deleteProfile(
        id: try profileID(Fixtures.idA),
        cleanupSteps: [.credentialSweep(slot: nil, status: .pending)]
    )
    let corrupt = Data("{\"sentinel\":\"corrupt-manifest-2a96\",".utf8)
    try files.writeManifest(corrupt)

    func retainedCopies() throws -> [URL] {
        try FileManager.default
            .contentsOfDirectory(at: files.paths.storeDirectory, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent != files.paths.manifestFile.lastPathComponent }
            .filter { (try? Data(contentsOf: $0)) == corrupt }
    }

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    await #expect(throws: ProfileStoreError.notInRecovery) { try await store.discardRetainedCorruptManifest() }

    try await store.restoreManifestFromBackup()
    #expect(try retainedCopies().count == 1)

    // A relaunched store has no handle to the copy (U11).
    let relaunched = ProfileStore(paths: files.paths)
    try await relaunched.load()
    await #expect(throws: ProfileStoreError.notInRecovery) { try await relaunched.discardRetainedCorruptManifest() }
    #expect(try retainedCopies().count == 1)

    try await store.discardRetainedCorruptManifest()
    #expect(try retainedCopies().isEmpty)
    #expect(await store.manifestState == .ready)
    #expect(try await store.cleanupEntries().map(\.profileID.rawValue) == [Fixtures.idA])
    await #expect(throws: ProfileStoreError.notInRecovery) { try await store.discardRetainedCorruptManifest() }
}

@Test
func corruptManifestCanBeDiscardedToEmpty() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))
    try await seed.deleteProfile(
        id: try profileID(Fixtures.idA),
        cleanupSteps: [.credentialSweep(slot: nil, status: .pending)]
    )
    try files.writeManifest(Data("{not a manifest".utf8))

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    #expect(await store.manifestState == .recovery)

    try await store.discardCorruptManifest()
    #expect(await store.manifestState == .ready)
    #expect(try await store.cleanupEntries().isEmpty)
}

@Test
func manifestDecodeRejectsUnknownKey() {
    let json = #"{"entries":[],"extra":1,"schemaVersion":1}"#
    #expect(throws: ProfileStoreError.manifestCorrupt) {
        try CleanupManifestCodec.decode(Data(json.utf8))
    }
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
